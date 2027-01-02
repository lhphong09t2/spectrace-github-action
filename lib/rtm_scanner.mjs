/**
 * Deterministic Bounded Requirements & Verification Link Scanner for RevClamp SpecTrace CI Gate.
 *
 * Security & Determinism Invariants:
 * - Zero external dependencies, pure Node.js 20 ESM, zero shell execution.
 * - Uses lstatSync + O_RDONLY | O_NOFOLLOW + fstatSync finite non-negative size + bounded readSync loop.
 * - Full-buffer binary detection (NUL bytes, UTF-16/UTF-32 BOM, fatal UTF-8) skips binary files cleanly.
 * - Skips symlinks and rejects directory escapes outside realRoot (recording notices for zero-echo scrubbing).
 * - Static ReDoS guard on custom Pro requirement ID patterns (<= 6 total / <= 2 unbounded quantifiers,
 *   zero nested quantifiers, zero lookarounds/backreferences, zero empty-string matches).
 * - Locale-independent UTF-16 code-unit sorting everywhere.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DANGEROUS_KEYS,
  INVISIBLE_UNICODE_RE,
  isBinaryOrNonUtf8Buffer,
  safeJsonParse,
  stripInvisibleUnicode,
  toSafeString,
} from './secret_redactor.mjs';

export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
export const HARD_MAX_FILE_BYTES = 10 * 1024 * 1024;
export const HARD_MAX_FILES = 5000;
export const MAX_DIR_DEPTH = 32;
export const MAX_CUSTOM_PATTERN_LEN = 128;

export const DEFAULT_REQ_ID_PATTERN =
  '(?:(?:REQ|SPEC|SRS|USER|SOC2)-\\d{1,7}(?:\\.\\d{1,7}){0,4}(?:-[A-Z0-9]{1,12})?|(?:FDA-21CFR|ISO-13485|IEC-62304|ISO-26262)-[A-Z0-9]{1,16}(?:\\.\\d{1,7}){0,3}(?:-[A-Z0-9]{1,16})?)';

const IGNORED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'dist',
  'build',
  'out',
  'target',
  '.next',
  '.venv',
  'venv',
  'coverage',
  'vendor',
]);
const SPEC_EXTENSIONS = new Set(['.md', '.markdown', '.txt', '.json', '.yaml', '.yml', '.csv']);
const BINARY_ASSET_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.tif', '.avif',
  '.pdf', '.zip', '.gz', '.tgz', '.tar', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.whl',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.mov', '.avi',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.a', '.class', '.pyc', '.wasm',
  '.sqlite', '.db', '.parquet', '.arrow', '.docx', '.xlsx', '.pptx',
  '.dat', '.img', '.iso', '.dmg', '.deb', '.rpm', '.pkg', '.psd', '.ai', '.sketch', '.fig',
  '.pb', '.onnx', '.pt', '.safetensors',
]);
const KNOWN_TEXT_EXTENSIONS = new Set([
  '.md', '.markdown', '.txt', '.json', '.yaml', '.yml', '.csv',
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go', '.rs',
  '.java', '.kt', '.cs', '.c', '.cpp', '.cc', '.h', '.hpp', '.rb',
  '.php', '.swift', '.scala', '.sh', '.bash', '.zsh', '.ps1',
  '.xml', '.html', '.htm', '.css', '.scss', '.less', '.sql', '.toml',
  '.ini', '.cfg', '.conf', '.tf', '.hcl', '.proto', '.graphql', '.vue', '.svelte',
]);

function hasBinaryHeaderPrefix(absPath) {
  let fd;
  try {
    const flags =
      (fs.constants?.O_RDONLY ?? 0) |
      (typeof fs.constants?.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0) |
      (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
    fd = fs.openSync(absPath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0) return false;
    const probeLen = Math.min(512, st.size);
    const buf = Buffer.allocUnsafe(probeLen);
    const n = fs.readSync(fd, buf, 0, probeLen, 0);
    if (n <= 0) return false;
    const slice = buf.subarray(0, n);
    if (slice.includes(0)) return true;
    if (n >= 2 && ((slice[0] === 0xff && slice[1] === 0xfe) || (slice[0] === 0xfe && slice[1] === 0xff))) {
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}
const MAX_BINARY_SKIP_ENTRIES = HARD_MAX_FILES * 4;
const BASELINE_FILENAME = '.spectrace-baseline.json';

export function cmpCodeUnits(a, b) {
  const sa = toSafeString(a);
  const sb = toSafeString(b);
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}

function normalizePosix(relPath) {
  return String(relPath || '').split(path.sep).join('/');
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

/**
 * Linear glob matcher supporting '*' and '**' without catastrophic backtracking.
 */
export function matchSimpleGlob(globStr, relPosix) {
  const patterns = String(globStr || '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (patterns.length === 0) return true;

  for (const pat of patterns) {
    if (matchSinglePattern(pat, relPosix)) return true;
  }
  return false;
}

const MAX_GLOB_PATTERN_LEN = 256;
const MAX_GLOB_WILDCARDS = 16;

function matchSegmentDp(patSeg, txtSeg) {
  const m = patSeg.length;
  const n = txtSeg.length;
  let prev = new Uint8Array(n + 1);
  prev[0] = 1;
  for (let i = 1; i <= m; i += 1) {
    const curr = new Uint8Array(n + 1);
    const ch = patSeg[i - 1];
    if (ch === '*') {
      curr[0] = prev[0];
      for (let j = 1; j <= n; j += 1) {
        curr[j] = prev[j] || curr[j - 1] ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= n; j += 1) {
        if (prev[j - 1] && (ch === '?' || ch === txtSeg[j - 1])) {
          curr[j] = 1;
        }
      }
    }
    prev = curr;
  }
  return prev[n] === 1;
}

function matchSinglePattern(pattern, target) {
  const cleanedPat = String(pattern || '').replace(/^\.\//, '').replace(/\/+/g, '/');
  if (!cleanedPat || cleanedPat.length > MAX_GLOB_PATTERN_LEN) return false;

  let wildcardCount = 0;
  for (let i = 0; i < cleanedPat.length; i += 1) {
    if (cleanedPat[i] === '*' || cleanedPat[i] === '?') {
      wildcardCount += 1;
      if (wildcardCount > MAX_GLOB_WILDCARDS) return false;
    }
  }

  const rawPSegs = cleanedPat.split('/').filter(Boolean);
  const pSegs = [];
  for (const s of rawPSegs) {
    if (s === '**' && pSegs[pSegs.length - 1] === '**') continue;
    pSegs.push(s);
  }
  const tSegs = String(target || '').replace(/^\.\//, '').replace(/\/+/g, '/').split('/').filter(Boolean);

  const P = pSegs.length;
  const T = tSegs.length;
  let prev = new Uint8Array(T + 1);
  prev[0] = 1;

  for (let i = 1; i <= P; i += 1) {
    const curr = new Uint8Array(T + 1);
    const pSeg = pSegs[i - 1];
    if (pSeg === '**') {
      curr[0] = prev[0];
      for (let j = 1; j <= T; j += 1) {
        curr[j] = prev[j] || curr[j - 1] ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= T; j += 1) {
        if (prev[j - 1] && matchSegmentDp(pSeg, tSegs[j - 1])) {
          curr[j] = 1;
        }
      }
    }
    prev = curr;
  }
  return prev[T] === 1;
}

/**
 * Static ReDoS validator for custom Pro requirement ID regex patterns.
 * Rejects patterns with > 6 total quantifiers, > 2 unbounded quantifiers,
 * nested quantifiers, lookarounds, backreferences, excessive repetition bounds, or empty-string match.
 */
export function validateCustomReqIdRegex(rawPattern) {
  if (typeof rawPattern !== 'string') {
    return { ok: false, error: 'Custom req-id-pattern must be a string.' };
  }
  const pattern = rawPattern.trim();
  if (!pattern || pattern.length > MAX_CUSTOM_PATTERN_LEN) {
    return { ok: false, error: `Custom req-id-pattern must be 1..${MAX_CUSTOM_PATTERN_LEN} characters.` };
  }
  if (/[\x00-\x1f\x7f]/.test(pattern)) {
    return { ok: false, error: 'Custom req-id-pattern contains forbidden control characters.' };
  }
  if (/\(\?[=!<]/.test(pattern)) {
    return { ok: false, error: 'Custom req-id-pattern forbids lookahead/lookbehind assertions.' };
  }
  if (/\\[1-9]|\\k</.test(pattern)) {
    return { ok: false, error: 'Custom req-id-pattern forbids backreferences.' };
  }

  let inClass = false;
  let totalQuantifiers = 0;
  let unboundedQuantifiers = 0;
  let lastAtomWasQuantified = false;
  let lastClosedGroupHadQuantifier = false;
  let lastClosedGroupHadAlternation = false;
  let seenMultiQuantInBranch = false;
  let unquantifiedSeparators = 1;
  const groupStack = [];

  const markConsumingAtom = () => {
    if (groupStack.length > 0) {
      const top = groupStack[groupStack.length - 1];
      top.hasAtom = true;
      top.branchHasAtom = true;
    }
  };

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\') {
      if (i + 1 >= pattern.length) {
        return { ok: false, error: 'Custom req-id-pattern ends with trailing backslash.' };
      }
      const esc = pattern[i + 1];
      i += 1;
      if (esc !== 'b' && esc !== 'B') {
        markConsumingAtom();
        unquantifiedSeparators += 1;
      }
      lastAtomWasQuantified = false;
      lastClosedGroupHadQuantifier = false;
      lastClosedGroupHadAlternation = false;
      continue;
    }
    if (inClass) {
      if (ch === ']') {
        inClass = false;
        markConsumingAtom();
        unquantifiedSeparators += 1;
        lastAtomWasQuantified = false;
        lastClosedGroupHadQuantifier = false;
        lastClosedGroupHadAlternation = false;
      }
      continue;
    }
    if (ch === '[') {
      inClass = true;
      lastAtomWasQuantified = false;
      lastClosedGroupHadQuantifier = false;
      lastClosedGroupHadAlternation = false;
      continue;
    }
    if (ch === '(') {
      if (pattern[i + 1] === '?') {
        if (pattern[i + 2] === ':') {
          i += 2;
        } else {
          return { ok: false, error: 'Custom req-id-pattern only permits non-capturing (?:...) group extensions.' };
        }
      }
      groupStack.push({
        hasQuantifier: false,
        hasAlternation: false,
        hasAtom: false,
        branchHasAtom: false,
      });
      lastAtomWasQuantified = false;
      lastClosedGroupHadQuantifier = false;
      lastClosedGroupHadAlternation = false;
      continue;
    }
    if (ch === '|') {
      if (groupStack.length > 0) {
        const top = groupStack[groupStack.length - 1];
        if (!top.branchHasAtom) {
          return { ok: false, error: 'Custom req-id-pattern forbids empty alternation branches.' };
        }
        top.hasAlternation = true;
        top.branchHasAtom = false;
      }
      seenMultiQuantInBranch = false;
      unquantifiedSeparators = 1;
      lastAtomWasQuantified = false;
      lastClosedGroupHadQuantifier = false;
      lastClosedGroupHadAlternation = false;
      continue;
    }
    if (ch === ')') {
      if (groupStack.length === 0) {
        return { ok: false, error: 'Custom req-id-pattern has unmatched closing parenthesis.' };
      }
      const popped = groupStack.pop();
      if (!popped.hasAtom || !popped.branchHasAtom) {
        return { ok: false, error: 'Custom req-id-pattern forbids empty groups or empty alternation branches.' };
      }
      lastClosedGroupHadQuantifier = popped.hasQuantifier;
      lastClosedGroupHadAlternation = popped.hasAlternation;
      if (groupStack.length > 0) {
        const parent = groupStack[groupStack.length - 1];
        parent.hasAtom = true;
        parent.branchHasAtom = true;
        if (popped.hasQuantifier) parent.hasQuantifier = true;
        if (popped.hasAlternation) parent.hasAlternation = true;
      }
      if (!popped.hasQuantifier && popped.hasAtom) {
        unquantifiedSeparators += 1;
      }
      lastAtomWasQuantified = false;
      continue;
    }

    let isQuant = false;
    let isUnbounded = false;
    let isMultiRepeat = false;
    if (ch === '*' || ch === '+' || ch === '?') {
      isQuant = true;
      isUnbounded = ch === '*' || ch === '+';
      isMultiRepeat = ch === '*' || ch === '+';
    } else if (ch === '{') {
      const rest = pattern.slice(i);
      const braceMatch = rest.match(/^\{(\d+)(?:,(\d*))?\}/);
      if (braceMatch) {
        const minRep = Number(braceMatch[1]);
        const hasComma = braceMatch[0].includes(',');
        const maxRepStr = braceMatch[2];
        const maxRep = hasComma ? (maxRepStr === '' ? Infinity : Number(maxRepStr)) : minRep;
        if (minRep > 64 || (maxRepStr && Number(maxRepStr) > 64)) {
          return { ok: false, error: 'Custom req-id-pattern repetition bound exceeds maximum 64.' };
        }
        isQuant = true;
        isUnbounded = hasComma && maxRepStr === '';
        isMultiRepeat = maxRep > 1;
        i += braceMatch[0].length - 1;
      }
    }

    if (isQuant) {
      if (lastAtomWasQuantified) {
        return { ok: false, error: 'Custom req-id-pattern contains adjacent/chained quantifiers (ReDoS risk).' };
      }
      if (lastClosedGroupHadQuantifier) {
        return { ok: false, error: 'Custom req-id-pattern contains nested quantifiers (ReDoS risk).' };
      }
      if (isMultiRepeat && lastClosedGroupHadAlternation) {
        return { ok: false, error: 'Custom req-id-pattern forbids multi-repeat quantifiers on alternation groups (ReDoS risk).' };
      }
      if (isMultiRepeat && seenMultiQuantInBranch && unquantifiedSeparators <= 1) {
        return { ok: false, error: 'Custom req-id-pattern contains consecutive overlapping quantifiers (ReDoS risk).' };
      }
      totalQuantifiers += 1;
      if (isUnbounded) unboundedQuantifiers += 1;
      if (totalQuantifiers > 6 || unboundedQuantifiers > 2) {
        return {
          ok: false,
          error: `Custom req-id-pattern exceeds static ReDoS bounds (total=${totalQuantifiers}/6, unbounded=${unboundedQuantifiers}/2).`,
        };
      }
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasQuantifier = true;
      }
      if (isMultiRepeat) {
        seenMultiQuantInBranch = true;
        unquantifiedSeparators = 0;
      } else {
        unquantifiedSeparators = Math.max(0, unquantifiedSeparators - 1);
      }
      lastAtomWasQuantified = true;
      lastClosedGroupHadQuantifier = false;
      lastClosedGroupHadAlternation = false;
      continue;
    }

    if (ch === '^' || ch === '$') {
      return { ok: false, error: 'Custom req-id-pattern forbids line anchors (^ or $).' };
    }
    markConsumingAtom();
    unquantifiedSeparators += 1;
    lastAtomWasQuantified = false;
    lastClosedGroupHadQuantifier = false;
    lastClosedGroupHadAlternation = false;
  }

  if (inClass || groupStack.length > 0) {
    return { ok: false, error: 'Custom req-id-pattern has unclosed character class or group.' };
  }

  let rawCompiled;
  let compiled;
  try {
    rawCompiled = new RegExp(pattern);
    compiled = new RegExp(`\\b(?:${pattern})\\b`, 'g');
  } catch (err) {
    return { ok: false, error: `Invalid custom req-id-pattern regex: ${err?.message || err}` };
  }
  if (rawCompiled.test('') || rawCompiled.test(' ') || compiled.test('')) {
    return { ok: false, error: 'Custom req-id-pattern must not match empty strings or whitespace.' };
  }
  compiled.lastIndex = 0;
  return { ok: true, regex: compiled, pattern };
}

export function buildDefaultReqIdRegex() {
  return new RegExp(`\\b${DEFAULT_REQ_ID_PATTERN}\\b`, 'g');
}

/**
 * Reads a regular file safely via lstatSync + O_RDONLY | O_NOFOLLOW + fstatSync finite non-negative size
 * + chunked bounded readSync loop + full-buffer NUL / UTF-16/32 BOM / fatal UTF-8 binary check.
 */
export function readBoundedRegularBytes(absPath, maxFileBytes = DEFAULT_MAX_FILE_BYTES) {
  const limit = Number.isFinite(Number(maxFileBytes)) && Number(maxFileBytes) > 0
    ? Math.floor(Number(maxFileBytes))
    : DEFAULT_MAX_FILE_BYTES;
  const hasOnoFollow = typeof fs.constants?.O_NOFOLLOW === 'number';
  if (typeof fs.lstatSync === 'function') {
    let lst;
    try {
      lst = fs.lstatSync(absPath);
    } catch (err) {
      return {
        ok: false,
        code: err?.code,
        error: `Cannot inspect file safely "${path.basename(absPath)}": ${err?.code || 'unreadable'}`,
      };
    }
    if (typeof lst.isSymbolicLink === 'function' && lst.isSymbolicLink()) {
      return { ok: false, code: 'ELOOP', error: `Refusing symbolic link file "${path.basename(absPath)}".` };
    }
    if (typeof lst.isFile === 'function' && !lst.isFile()) {
      return { ok: false, code: 'EINVAL', error: `Target is not a regular file: "${path.basename(absPath)}".` };
    }
    if (!Number.isFinite(lst.size) || lst.size < 0 || lst.size > limit) {
      return {
        ok: false,
        code: 'EFBIG',
        error: `File "${path.basename(absPath)}" exceeds max-file-bytes limit (${limit} bytes).`,
      };
    }
  }

  let fd;
  try {
    const flags =
      (fs.constants?.O_RDONLY ?? 0) |
      (hasOnoFollow ? fs.constants.O_NOFOLLOW : 0) |
      (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
    fd = fs.openSync(absPath, flags);
  } catch (err) {
    return {
      ok: false,
      code: err?.code,
      error: `Cannot open file safely "${path.basename(absPath)}": ${err?.code || 'open error'}`,
    };
  }

  try {
    const st = fs.fstatSync(fd);
    if (typeof st.isSymbolicLink === 'function' && st.isSymbolicLink()) {
      return { ok: false, code: 'ELOOP', error: `Refusing symbolic link file "${path.basename(absPath)}".` };
    }
    if (!st.isFile()) {
      return { ok: false, code: 'EINVAL', error: `Target is not a regular file: "${path.basename(absPath)}".` };
    }
    if (!Number.isFinite(st.size) || st.size < 0 || st.size > limit) {
      return {
        ok: false,
        code: 'EFBIG',
        error: `File "${path.basename(absPath)}" (${Number.isFinite(st.size) ? st.size : 'invalid'} bytes) exceeds max-file-bytes limit (${limit} bytes).`,
      };
    }
    const chunkBuf = Buffer.allocUnsafe(Math.min(65536, limit + 1));
    const chunks = [];
    let total = 0;
    while (total <= limit) {
      const toRead = Math.min(chunkBuf.length, limit + 1 - total);
      const n = fs.readSync(fd, chunkBuf, 0, toRead, null);
      if (!n || n <= 0) break;
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
      total += n;
    }
    if (total > limit) {
      return {
        ok: false,
        code: 'EFBIG',
        error: `File "${path.basename(absPath)}" exceeds max-file-bytes limit (${limit} bytes).`,
      };
    }
    if (total === 0) {
      return { ok: true, skippedBinary: false, sizeBytes: 0, bytes: new Uint8Array(0), text: '' };
    }
    const bytes = new Uint8Array(Buffer.concat(chunks, total));
    if (isBinaryOrNonUtf8Buffer(bytes)) {
      return { ok: true, skippedBinary: true, sizeBytes: bytes.byteLength, bytes, text: '' };
    }
    return {
      ok: true,
      skippedBinary: false,
      sizeBytes: bytes.byteLength,
      bytes,
      text: new TextDecoder('utf-8', { fatal: true }).decode(bytes),
    };
  } catch (err) {
    return {
      ok: false,
      code: err?.code,
      error: `Failed reading "${path.basename(absPath)}": ${err?.code || 'read error'}`,
    };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

/**
 * Reads a regular file via lstatSync + O_RDONLY | O_NOFOLLOW + fstatSync with strict per-file byte limit
 * and full-buffer NUL / UTF-16/32 BOM / fatal UTF-8 binary detection.
 */
export function readRegularTextFileBounded(absPath, maxFileBytes = DEFAULT_MAX_FILE_BYTES) {
  const res = readBoundedRegularBytes(absPath, maxFileBytes);
  if (!res.ok) {
    return { ok: false, exitCode: 2, error: res.error };
  }
  return {
    ok: true,
    skippedBinary: res.skippedBinary,
    sizeBytes: res.sizeBytes,
    text: res.text,
  };
}

export function normalizeSpecBody(text) {
  return toSafeString(text)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .trim();
}

export function computeRequirementBodySha256(id, title, body) {
  const canonical = `${toSafeString(id).trim()}\n${normalizeSpecBody(title)}\n${normalizeSpecBody(body)}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function extractFirstReqMatch(text, reqIdRegex) {
  reqIdRegex.lastIndex = 0;
  const m = reqIdRegex.exec(toSafeString(text));
  reqIdRegex.lastIndex = 0;
  return m ? { id: m[0], index: m.index } : null;
}

function extractFirstReqId(text, reqIdRegex) {
  const m = extractFirstReqMatch(text, reqIdRegex);
  return m ? m.id : null;
}

function extractAllReqIds(text, reqIdRegex) {
  const found = [];
  reqIdRegex.lastIndex = 0;
  let m;
  const src = toSafeString(text);
  while ((m = reqIdRegex.exec(src)) !== null) {
    if (!m[0]) break;
    found.push(m[0]);
  }
  reqIdRegex.lastIndex = 0;
  return found;
}

function parseCsvRowsWithLines(rawText) {
  const text = toSafeString(rawText).replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let currentLine = 1;
  let rowStartLine = 1;
  let rowStarted = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (!rowStarted) {
      rowStartLine = currentLine;
      rowStarted = true;
    }
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < text.length && text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else if (ch === '\r') {
        if (i + 1 < text.length && text[i + 1] === '\n') {
          field += '\r\n';
          i += 1;
        } else {
          field += '\r';
        }
        currentLine += 1;
      } else if (ch === '\n') {
        field += '\n';
        currentLine += 1;
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (i + 1 < text.length && text[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push({ cells: row, startLine: rowStartLine });
      row = [];
      field = '';
      rowStarted = false;
      currentLine += 1;
    } else if (ch === '\n') {
      row.push(field);
      rows.push({ cells: row, startLine: rowStartLine });
      row = [];
      field = '';
      rowStarted = false;
      currentLine += 1;
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push({ cells: row, startLine: rowStartLine });
  }
  return rows;
}

const STRONG_SPEC_ORIGINS = new Set(['json', 'csv', 'yaml', 'md-heading']);

function originRank(origin) {
  if (STRONG_SPEC_ORIGINS.has(origin)) return 3;
  if (origin === 'md-table') return 2;
  if (origin === 'md-bullet') return 1;
  return 0;
}

function normalizeSpecHeader(raw) {
  return stripInvisibleUnicode(toSafeString(raw))
    .replace(/[`*]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[\s_-]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function isIdHeader(h) {
  return h === 'id' || h === 'req_id' || h === 'requirement_id' || h === 'requirement';
}

function isTitleHeader(h) {
  return h === 'title' || h === 'summary' || h === 'name';
}

function isStatusHeader(h) {
  return h === 'status' || h === 'state';
}

function isPriorityHeader(h) {
  return h === 'priority' || h === 'safety_class' || h === 'class';
}

function isBodyHeader(h) {
  return h === 'body' || h === 'description' || h === 'details' || h === 'acceptance_criteria';
}

function matchMarkdownFence(line) {
  const s = toSafeString(line);
  const backtick = s.match(/^\s{0,3}(`{3,})[^`]*$/);
  if (backtick) return { char: '`', len: backtick[1].length };
  const tilde = s.match(/^\s{0,3}(~{3,}).*$/);
  if (tilde) return { char: '~', len: tilde[1].length };
  return null;
}

function isClosingMarkdownFence(line, fenceChar, fenceLen) {
  const m = toSafeString(line).match(/^\s{0,3}(`{3,}|~{3,})\s*$/);
  return Boolean(m && m[1][0] === fenceChar && m[1].length >= fenceLen);
}

function computeFencedMarkdownLines(lines, startIdx = 0) {
  const fenced = new Set();
  let fenceChar = '';
  let fenceLen = 0;
  for (let idx = startIdx; idx < lines.length; idx += 1) {
    const line = lines[idx];
    if (fenceChar) {
      fenced.add(idx);
      if (isClosingMarkdownFence(line, fenceChar, fenceLen)) {
        fenceChar = '';
        fenceLen = 0;
      }
      continue;
    }
    const openFence = matchMarkdownFence(line);
    if (openFence) {
      fenceChar = openFence.char;
      fenceLen = openFence.len;
      fenced.add(idx);
    }
  }
  return fenced;
}

export function isGeneratedSpecTraceExport(text, relPath = '') {
  const normRel = toSafeString(relPath).replace(/\\/g, '/');
  const baseName = path.posix.basename(normRel).toLowerCase();
  if (baseName === BASELINE_FILENAME) return true;

  const cleaned = stripInvisibleUnicode(toSafeString(text));
  const trimmed = cleaned.trimStart();
  if (!trimmed) return false;
  if (
    trimmed.startsWith('<!-- spectrace-generated-export: true -->') ||
    trimmed.startsWith('<!-- revclamp-spectrace-ci-gate -->')
  ) {
    return true;
  }

  if (trimmed.startsWith('{')) {
    if (
      /"generator"\s*:\s*"revclamp-spectrace-[^"]+"/.test(trimmed) ||
      /"format"\s*:\s*"revclamp-spectrace-baseline"/.test(trimmed)
    ) {
      return true;
    }
    if (
      /"matrix_sha256"\s*:/.test(trimmed) &&
      /"schemaVersion"\s*:/.test(trimmed) &&
      /"requirements"\s*:/.test(trimmed) &&
      (/"complianceStandards"\s*:/.test(trimmed) ||
        /"violations"\s*:/.test(trimmed) ||
        /"orphans"\s*:/.test(trimmed))
    ) {
      return true;
    }
    if (
      /"\$schema"\s*:\s*"[^"]*sarif[^"]*"/i.test(trimmed) &&
      /"name"\s*:\s*"RevClamp SpecTrace/.test(trimmed)
    ) {
      return true;
    }
  }

  if (
    (trimmed.startsWith('## RevClamp SpecTrace CI Gate:') ||
      trimmed.startsWith('# RevClamp SpecTrace - Requirements Traceability Matrix')) &&
    (trimmed.includes('- **Matrix SHA-256:**') ||
      trimmed.includes('| REQ-ID | Title | Priority | Code Links | Test Links |') ||
      trimmed.includes('| REQ-ID | Title | Safety Class | Code Links | Test Links | Body SHA-256 |'))
  ) {
    return true;
  }

  const ext = path.extname(normRel).toLowerCase();
  if (ext === '.csv' || (!ext && /^"?REQ-ID"?\s*,/i.test(trimmed))) {
    const firstLine = trimmed.split(/\r?\n/, 1)[0] || '';
    const firstRow = parseCsvRowsWithLines(firstLine)[0]?.cells || [];
    const cols = firstRow.map((c) => normalizeSpecHeader(c));
    if (
      cols.length >= 9 &&
      cols[0] === 'req_id' &&
      cols.includes('source_file') &&
      cols.includes('code_links') &&
      cols.includes('test_links') &&
      (cols.includes('body_sha256') || cols.includes('body_sha_256'))
    ) {
      return true;
    }
  }
  return false;
}

function locateJsonSpecLocations(rawText, isTopLevelArray) {
  const s = toSafeString(rawText);
  const len = s.length;
  const arrayDepth = isTopLevelArray ? 1 : 2;
  const itemDepth = arrayDepth + 1;
  const locsByIndex = new Map();
  let i = 0;
  let line = 1;
  let col = 1;
  let depth = 0;
  let inReqArray = false;
  let expectReqArray = false;
  let elementIdx = 0;
  let pendingKey = null;

  const advance = (ch) => {
    if (ch === '\r') {
      if (i + 1 < len && s[i + 1] === '\n') i += 1;
      line += 1;
      col = 1;
    } else if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
    i += 1;
  };

  const skipWs = () => {
    while (i < len) {
      const ch = s[i];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        advance(ch);
      } else {
        break;
      }
    }
  };

  const readJsonString = () => {
    const startLine = line;
    const startCol = col;
    const rawStart = i;
    advance('"');
    while (i < len) {
      const ch = s[i];
      if (ch === '\\') {
        advance(ch);
        if (i < len) advance(s[i]);
        continue;
      }
      if (ch === '"') {
        const rawEnd = i + 1;
        advance('"');
        let decoded = '';
        try {
          decoded = JSON.parse(s.slice(rawStart, rawEnd));
        } catch {
          decoded = s.slice(rawStart + 1, rawEnd - 1);
        }
        return { value: decoded, line: startLine, col: startCol };
      }
      advance(ch);
    }
    return { value: '', line: startLine, col: startCol };
  };

  while (i < len) {
    skipWs();
    if (i >= len) break;
    const ch = s[i];
    if (ch === '"') {
      const tok = readJsonString();
      skipWs();
      if (i < len && s[i] === ':') {
        advance(':');
        if (!isTopLevelArray && depth === 1 && tok.value === 'requirements') {
          expectReqArray = true;
        } else if (inReqArray && depth === itemDepth) {
          if (
            tok.value === 'id' ||
            tok.value === 'reqId' ||
            tok.value === 'req_id' ||
            tok.value === 'requirement_id'
          ) {
            pendingKey = tok.value;
          } else {
            pendingKey = null;
          }
        }
      } else {
        if (inReqArray && depth === itemDepth && pendingKey) {
          let entry = locsByIndex.get(elementIdx);
          if (!entry) {
            entry = Object.create(null);
            locsByIndex.set(elementIdx, entry);
          }
          if (!entry[pendingKey]) {
            entry[pendingKey] = { line: tok.line, column: tok.col + 1 };
          }
          pendingKey = null;
        } else if (!isTopLevelArray && depth === 1) {
          expectReqArray = false;
        }
      }
      continue;
    }

    if (ch === '[') {
      depth += 1;
      if (isTopLevelArray && depth === 1) {
        inReqArray = true;
        elementIdx = 0;
      } else if (!isTopLevelArray && expectReqArray && depth === 2) {
        inReqArray = true;
        expectReqArray = false;
        elementIdx = 0;
      }
      pendingKey = null;
      advance(ch);
      continue;
    }
    if (ch === ']') {
      if (inReqArray && depth === arrayDepth) {
        inReqArray = false;
      }
      depth = Math.max(0, depth - 1);
      pendingKey = null;
      advance(ch);
      continue;
    }
    if (ch === '{') {
      depth += 1;
      if (!isTopLevelArray && depth === 2) {
        expectReqArray = false;
      }
      pendingKey = null;
      advance(ch);
      continue;
    }
    if (ch === '}') {
      depth = Math.max(0, depth - 1);
      pendingKey = null;
      advance(ch);
      continue;
    }
    if (ch === ',') {
      if (inReqArray && depth === arrayDepth) {
        elementIdx += 1;
      }
      pendingKey = null;
      advance(ch);
      continue;
    }
    if (!isTopLevelArray && depth === 1 && expectReqArray) {
      expectReqArray = false;
    }
    pendingKey = null;
    advance(ch);
  }
  return locsByIndex;
}

function parseJsonSpecs(text, relPath, reqIdRegex) {
  if (isGeneratedSpecTraceExport(text, relPath)) return [];
  let parsed;
  try {
    parsed = safeJsonParse(text);
  } catch {
    return [];
  }
  const isTopArray = Array.isArray(parsed);
  const list = isTopArray
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.requirements)
      ? parsed.requirements
      : [];
  const locsByIndex = list.length > 0 ? locateJsonSpecLocations(text, isTopArray) : new Map();
  const out = [];
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!item || typeof item !== 'object') continue;
    const rawId = stripInvisibleUnicode(toSafeString(item.id ?? item.reqId ?? item.req_id ?? item.requirement_id)).trim();
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (!matchedId || matchedId !== rawId) continue;
    const title = toSafeString(item.title ?? item.summary).trim();
    const body = toSafeString(item.body ?? item.description ?? title).trim();
    const priority = toSafeString(item.priority ?? item.safetyClass ?? item.safety_class).trim() || 'Standard';
    const status = toSafeString(item.status).trim() || 'Approved';
    const itemLoc = locsByIndex.get(i);
    const chosenLoc =
      (item.id !== undefined ? itemLoc?.id : null) ||
      (item.reqId !== undefined ? itemLoc?.reqId : null) ||
      (item.req_id !== undefined ? itemLoc?.req_id : null) ||
      (item.requirement_id !== undefined ? itemLoc?.requirement_id : null) ||
      itemLoc?.id ||
      itemLoc?.reqId ||
      itemLoc?.req_id ||
      itemLoc?.requirement_id ||
      null;
    out.push({
      id: matchedId,
      title: title || matchedId,
      rawBody: body || title || matchedId,
      priority,
      status,
      sourceFile: relPath,
      line: chosenLoc?.line || i + 1,
      origin: 'json',
      bodySha256: computeRequirementBodySha256(matchedId, title || matchedId, body || title || matchedId),
    });
  }
  return out;
}

function parseCsvSpecs(text, relPath, reqIdRegex) {
  if (isGeneratedSpecTraceExport(text, relPath)) return [];
  const rows = parseCsvRowsWithLines(text);
  if (rows.length === 0) return [];
  const header = rows[0].cells.map((h) => normalizeSpecHeader(h));
  const idIdx = header.findIndex((h) => isIdHeader(h));
  const titleIdx = header.findIndex((h) => isTitleHeader(h));
  const statusIdx = header.findIndex((h) => isStatusHeader(h));
  const prioIdx = header.findIndex((h) => isPriorityHeader(h));
  const bodyIdx = header.findIndex((h) => isBodyHeader(h));
  const firstCellClean = stripInvisibleUnicode(toSafeString(rows[0].cells[0])).trim().replace(/^'/, '');
  const hasHeader =
    idIdx !== -1 ||
    ((titleIdx !== -1 || statusIdx !== -1 || prioIdx !== -1 || bodyIdx !== -1) &&
      !extractFirstReqId(firstCellClean, reqIdRegex));
  const startRow = hasHeader ? 1 : 0;
  const colId = hasHeader ? (idIdx !== -1 ? idIdx : 0) : 0;
  const colTitle = hasHeader ? titleIdx : 1;
  const colStatus = hasHeader ? statusIdx : 2;
  const colPrio = hasHeader ? prioIdx : 3;

  const out = [];
  for (let r = startRow; r < rows.length; r += 1) {
    const cells = rows[r].cells;
    if (!cells || cells.length === 0) continue;
    const rawId = stripInvisibleUnicode(toSafeString(cells[colId])).trim().replace(/^'/, '');
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (!matchedId || matchedId !== rawId) continue;
    const title = colTitle !== -1 ? toSafeString(cells[colTitle]).trim() : '';
    const status = (colStatus !== -1 ? toSafeString(cells[colStatus]).trim() : '') || 'Approved';
    const priority = (colPrio !== -1 ? toSafeString(cells[colPrio]).trim() : '') || 'Standard';
    const body = bodyIdx !== -1 ? toSafeString(cells[bodyIdx]).trim() : title;
    out.push({
      id: matchedId,
      title: title || matchedId,
      rawBody: body || title || matchedId,
      priority,
      status,
      sourceFile: relPath,
      line: rows[r].startLine,
      origin: 'csv',
      bodySha256: computeRequirementBodySha256(matchedId, title || matchedId, body || title || matchedId),
    });
  }
  return out;
}

function unquoteYamlScalar(val) {
  const s = toSafeString(val).trim();
  if (s.startsWith('"')) {
    let out = '';
    for (let i = 1; i < s.length; i += 1) {
      const ch = s[i];
      if (ch === '\\' && i + 1 < s.length) {
        const next = s[i + 1];
        if (next === 'n') out += '\n';
        else if (next === 'r') out += '\r';
        else if (next === 't') out += '\t';
        else if (next === '"') out += '"';
        else if (next === '\\') out += '\\';
        else out += `\\${next}`;
        i += 1;
        continue;
      }
      if (ch === '"') {
        const rest = s.slice(i + 1);
        if (rest === '' || /^[ \t]+(?:#.*)?$/.test(rest)) {
          return out;
        }
        break;
      }
      out += ch;
    }
  } else if (s.startsWith("'")) {
    let out = '';
    for (let i = 1; i < s.length; i += 1) {
      const ch = s[i];
      if (ch === "'") {
        if (s[i + 1] === "'") {
          out += "'";
          i += 1;
          continue;
        }
        const rest = s.slice(i + 1);
        if (rest === '' || /^[ \t]+(?:#.*)?$/.test(rest)) {
          return out;
        }
        break;
      }
      out += ch;
    }
  }
  return s.replace(/(?:^|[ \t]+)#.*$/, '').trim();
}

const YAML_BLOCK_SCALAR_RE = /^([|>])(?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?$/;

function foldYamlBlockLines(lines) {
  let start = 0;
  let end = lines.length;
  while (start < end && lines[start] === '') start += 1;
  while (end > start && lines[end - 1] === '') end -= 1;
  if (start >= end) return '';
  let out = lines[start];
  let blankRun = 0;
  for (let i = start + 1; i < end; i += 1) {
    if (lines[i] === '') {
      blankRun += 1;
    } else if (blankRun > 0) {
      out += '\n'.repeat(blankRun) + lines[i];
      blankRun = 0;
    } else {
      out += ` ${lines[i]}`;
    }
  }
  return out;
}

function parseYamlSpecs(text, relPath, reqIdRegex) {
  const lines = toSafeString(text).replace(/\r\n/g, '\n').split('\n');
  const items = [];
  let current = null;
  let blockKey = null;
  let blockIndent = 0;
  let blockStyle = 'literal';
  let blockLines = [];
  let itemListIndent = null;
  let itemKeyIndent = null;

  const finalizeBlockScalar = () => {
    if (!blockKey || !current) {
      blockKey = null;
      blockLines = [];
      return;
    }
    if (blockStyle === 'folded') {
      current[blockKey] = foldYamlBlockLines(blockLines);
    } else {
      current[blockKey] = blockLines.join('\n').trim();
    }
    blockKey = null;
    blockLines = [];
  };

  const flushCurrent = () => {
    finalizeBlockScalar();
    const rawIdField = current ? current.id ?? current.req_id ?? current.reqId ?? current.requirement_id : null;
    if (!current || !rawIdField) {
      current = null;
      itemListIndent = null;
      itemKeyIndent = null;
      return;
    }
    const rawId = stripInvisibleUnicode(toSafeString(rawIdField)).trim();
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (matchedId && matchedId === rawId) {
      const title = toSafeString(current.title || current.summary).trim() || matchedId;
      const body = toSafeString(current.body || current.description).trim() || title;
      items.push({
        id: matchedId,
        title,
        rawBody: body,
        priority: toSafeString(current.priority || current.safetyClass || current.safety_class).trim() || 'Standard',
        status: toSafeString(current.status).trim() || 'Approved',
        sourceFile: relPath,
        line: current.line || 1,
        origin: 'yaml',
        bodySha256: computeRequirementBodySha256(matchedId, title, body),
      });
    }
    current = null;
    itemListIndent = null;
    itemKeyIndent = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const indent = raw.length - raw.trimStart().length;

    if (blockKey && current) {
      if (trimmed === '') {
        blockLines.push('');
        continue;
      }
      if (indent > blockIndent) {
        blockLines.push(trimmed);
        continue;
      }
      finalizeBlockScalar();
    }

    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const scanRaw = INVISIBLE_UNICODE_RE.test(raw) ? stripInvisibleUnicode(raw) : raw;
    const listStart = scanRaw.match(/^([ \t]*-[ \t]+)([A-Za-z0-9_-]+)[ \t]*:[ \t]*(.*)$/);
    if (listStart) {
      if (current && itemListIndent !== null && indent > itemListIndent) {
        continue;
      }
      flushCurrent();
      current = Object.create(null);
      current.line = i + 1;
      itemListIndent = indent;
      itemKeyIndent = listStart[1].length;
      const k = listStart[2].trim();
      const v = listStart[3].trim();
      if (!DANGEROUS_KEYS.has(k)) {
        const blockMatch = YAML_BLOCK_SCALAR_RE.exec(v);
        if (blockMatch) {
          blockKey = k;
          blockIndent = itemKeyIndent;
          blockStyle = blockMatch[1] === '>' ? 'folded' : 'literal';
          blockLines = [];
          current[k] = '';
        } else {
          const origColon = raw.indexOf(':');
          const origV = origColon !== -1 ? raw.slice(origColon + 1).trim() : v;
          current[k] = unquoteYamlScalar(origV);
        }
      }
      continue;
    }

    const bareList = scanRaw.match(/^([ \t]*)-[ \t]*(?:#.*)?$/);
    if (bareList) {
      if (current && itemListIndent !== null && indent > itemListIndent) {
        continue;
      }
      flushCurrent();
      current = Object.create(null);
      current.line = i + 1;
      itemListIndent = indent;
      itemKeyIndent = null;
      continue;
    }

    if (current) {
      if (itemListIndent !== null && indent <= itemListIndent) {
        flushCurrent();
        continue;
      }
      const kv = scanRaw.match(/^[ \t]+([A-Za-z0-9_-]+)[ \t]*:[ \t]*(.*)$/);
      if (kv) {
        if (itemKeyIndent === null) {
          itemKeyIndent = indent;
        } else if (indent > itemKeyIndent) {
          continue;
        }
        const k = kv[1].trim();
        const v = kv[2].trim();
        if (!DANGEROUS_KEYS.has(k)) {
          const blockMatch = YAML_BLOCK_SCALAR_RE.exec(v);
          if (blockMatch) {
            blockKey = k;
            blockIndent = indent;
            blockStyle = blockMatch[1] === '>' ? 'folded' : 'literal';
            blockLines = [];
            current[k] = '';
          } else {
            const origColon = raw.indexOf(':');
            const origV = origColon !== -1 ? raw.slice(origColon + 1).trim() : v;
            current[k] = unquoteYamlScalar(origV);
          }
        }
      }
    }
  }
  flushCurrent();
  return items;
}

function countTrailingBackslashes(str, endIdx) {
  let count = 0;
  for (let idx = endIdx - 1; idx >= 0 && str[idx] === '\\'; idx -= 1) {
    count += 1;
  }
  return count;
}

function hasUnescapedTrailingPipe(trimmedLine) {
  return (
    trimmedLine.startsWith('|') &&
    trimmedLine.endsWith('|') &&
    countTrailingBackslashes(trimmedLine, trimmedLine.length - 1) % 2 === 0
  );
}

function splitMarkdownTableRow(trimmedLine) {
  const inner = trimmedLine.slice(1, -1);
  const cells = [];
  let cur = '';
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === '\\' && i + 1 < inner.length && inner[i + 1] === '|') {
      cur += '|';
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < inner.length && inner[i + 1] === '\\') {
      cur += '\\\\';
      i += 1;
      continue;
    }
    if (ch === '|') {
      cells.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function isRequirementTableStart(lines, startIdx, fencedLines, reqIdRegex) {
  const firstTrim = (lines[startIdx] || '').trim();
  if (!hasUnescapedTrailingPipe(firstTrim)) return false;
  const firstCells = splitMarkdownTableRow(firstTrim);
  if (firstCells.length < 2) return false;

  const nextTrim = (lines[startIdx + 1] || '').trim();
  let colId = 0;
  let dataStart = startIdx;
  if (!fencedLines.has(startIdx + 1) && hasUnescapedTrailingPipe(nextTrim)) {
    const nextCells = splitMarkdownTableRow(nextTrim);
    if (nextCells.length >= 2 && nextCells.every((c) => /^:?-{2,}:?$/.test(c))) {
      const hdr = firstCells.map((h) => normalizeSpecHeader(h));
      const idIdx = hdr.findIndex((h) => isIdHeader(h));
      colId = idIdx !== -1 ? idIdx : 0;
      dataStart = startIdx + 2;
    }
  }

  for (let k = dataStart; k < lines.length; k += 1) {
    if (fencedLines.has(k)) break;
    const rowTrim = lines[k].trim();
    if (!hasUnescapedTrailingPipe(rowTrim)) break;
    const rowCells = splitMarkdownTableRow(rowTrim);
    if (rowCells.length < 2 || rowCells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
    const cleanCell = stripInvisibleUnicode(toSafeString(rowCells[colId]))
      .replace(/[`*]/g, '')
      .trim()
      .replace(/^_+|_+$/g, '');
    const matched = extractFirstReqId(cleanCell, reqIdRegex);
    if (matched && matched === cleanCell) {
      return true;
    }
  }
  return false;
}

function parseMarkdownSpecs(text, relPath, reqIdRegex) {
  if (isGeneratedSpecTraceExport(text, relPath)) return [];
  const lines = toSafeString(text).replace(/\r\n/g, '\n').split('\n');
  const out = [];
  const headingIds = new Set();
  const tableIds = new Set();
  const capturedLines = new Set();
  const fencedLines = computeFencedMarkdownLines(lines, 0);

  // Pass 1: Heading sections (### REQ-001: Title + multi-line body); preserve same-file duplicate headings
  for (let i = 0; i < lines.length; i += 1) {
    if (fencedLines.has(i)) continue;
    const line = lines[i];
    const hMatch = line.match(/^(#{1,6})[ \t]+(.+)$/);
    if (!hMatch) continue;
    const headingText = stripInvisibleUnicode(hMatch[2]).trim();
    const id = extractFirstReqId(headingText, reqIdRegex);
    if (!id) continue;

    capturedLines.add(i);
    const afterId = headingText
      .slice(headingText.indexOf(id) + id.length)
      .replace(/^[\s:\-\u2014|]+/, '')
      .trim();
    const parentLevel = hMatch[1].length;
    const bodyLines = [];
    let priority = 'Standard';
    let status = 'Approved';
    for (let j = i + 1; j < lines.length; j += 1) {
      const next = lines[j];
      if (fencedLines.has(j)) {
        bodyLines.push(next);
        capturedLines.add(j);
        continue;
      }
      const nextTrim = next.trim();
      if (/^---+$/.test(nextTrim)) break;
      const nextHeading = next.match(/^(#{1,6})[ \t]+(.+)$/);
      if (nextHeading) {
        if (nextHeading[1].length <= parentLevel) break;
        const nextHeadingText = stripInvisibleUnicode(nextHeading[2]).trim();
        if (extractFirstReqId(nextHeadingText, reqIdRegex)) break;
      }
      if (hasUnescapedTrailingPipe(nextTrim)) {
        if (isRequirementTableStart(lines, j, fencedLines, reqIdRegex)) {
          break;
        }
        // Capture contiguous non-requirement inline parameter/acceptance-criteria table into bodySha256
        while (j < lines.length && !fencedLines.has(j) && hasUnescapedTrailingPipe(lines[j].trim())) {
          bodyLines.push(lines[j]);
          capturedLines.add(j);
          j += 1;
        }
        j -= 1;
        continue;
      }
      const nextClean = INVISIBLE_UNICODE_RE.test(nextTrim) ? stripInvisibleUnicode(nextTrim).trim() : nextTrim;
      // Zero-overlap linear field extraction on already-trimmed line
      const prioM = nextClean.match(
        /^(?:[-*+][ \t]+)?\*{0,4}(?:Priority|Safety[ \t]*Class|Class)(?:\*{0,4}[ \t]*:|:[ \t]*\*{0,4})[ \t]*(.+)$/i
      );
      if (prioM) priority = prioM[1].replace(/\*+/g, '').trim() || priority;
      const statM = nextClean.match(
        /^(?:[-*+][ \t]+)?\*{0,4}Status(?:\*{0,4}[ \t]*:|:[ \t]*\*{0,4})[ \t]*(.+)$/i
      );
      if (statM) status = statM[1].replace(/\*+/g, '').trim() || status;
      bodyLines.push(next);
      capturedLines.add(j);
    }
    const rawBody = bodyLines.join('\n').trim() || afterId || id;
    const title = afterId || id;
    headingIds.add(id);
    out.push({
      id,
      title,
      rawBody,
      priority,
      status,
      sourceFile: relPath,
      line: i + 1,
      origin: 'md-heading',
      bodySha256: computeRequirementBodySha256(id, title, rawBody),
    });
  }

  // Pass 2: Header-aware Markdown tables (skip only when already owned by stronger heading in same file)
  let tableCols = null;
  for (let i = 0; i < lines.length; i += 1) {
    if (capturedLines.has(i) || fencedLines.has(i)) {
      tableCols = null;
      continue;
    }
    const trimmed = lines[i].trim();
    if (!hasUnescapedTrailingPipe(trimmed)) {
      tableCols = null;
      continue;
    }
    const cells = splitMarkdownTableRow(trimmed);
    if (cells.length < 2) continue;
    if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;

    const nextTrimmed = (lines[i + 1] || '').trim();
    if (hasUnescapedTrailingPipe(nextTrimmed)) {
      const nextCells = splitMarkdownTableRow(nextTrimmed);
      if (nextCells.length >= 2 && nextCells.every((c) => /^:?-{2,}:?$/.test(c))) {
        const hdr = cells.map((h) => normalizeSpecHeader(h));
        tableCols = {
          idIdx: hdr.findIndex((h) => isIdHeader(h)),
          titleIdx: hdr.findIndex((h) => isTitleHeader(h)),
          statusIdx: hdr.findIndex((h) => isStatusHeader(h)),
          prioIdx: hdr.findIndex((h) => isPriorityHeader(h)),
          bodyIdx: hdr.findIndex((h) => isBodyHeader(h)),
        };
        continue;
      }
    }

    const colId = tableCols && tableCols.idIdx !== -1 ? tableCols.idIdx : 0;
    const firstCellClean = stripInvisibleUnicode(toSafeString(cells[colId])).replace(/[`*]/g, '').trim().replace(/^_+|_+$/g, '');
    const id = extractFirstReqId(firstCellClean, reqIdRegex);
    if (!id || id !== firstCellClean) continue;
    if (headingIds.has(id)) {
      capturedLines.add(i);
      continue;
    }

    capturedLines.add(i);
    const title = tableCols
      ? (tableCols.titleIdx !== -1 ? toSafeString(cells[tableCols.titleIdx]).trim() : '') || id
      : (cells[1] || id).trim();
    const status = tableCols
      ? (tableCols.statusIdx !== -1 ? toSafeString(cells[tableCols.statusIdx]).trim() : '') || 'Approved'
      : (cells[2] || 'Approved').trim() || 'Approved';
    const priority = tableCols
      ? (tableCols.prioIdx !== -1 ? toSafeString(cells[tableCols.prioIdx]).trim() : '') || 'Standard'
      : (cells[3] || 'Standard').trim() || 'Standard';
    const rawBody = cells.filter((_, idx) => idx !== colId).join(' | ') || title;
    tableIds.add(id);
    out.push({
      id,
      title,
      rawBody,
      priority,
      status,
      sourceFile: relPath,
      line: i + 1,
      origin: 'md-table',
      bodySha256: computeRequirementBodySha256(id, title, rawBody),
    });
  }

  // Pass 3: Bullet items (skip only when already owned by stronger heading or table in same file)
  for (let i = 0; i < lines.length; i += 1) {
    if (capturedLines.has(i) || fencedLines.has(i)) continue;
    const lineTrim = lines[i].trim();
    const bMatch = lineTrim.match(/^[-*+][ \t]+(.+)$/);
    if (!bMatch) continue;
    const content = stripInvisibleUnicode(bMatch[1]).trim();
    if (/^\[[^\]]*\]\([^)]*\)/.test(content)) continue;
    const effectiveContent = content.replace(/^\[[ xX]\][ \t]+/, '');
    const matched = extractFirstReqMatch(effectiveContent, reqIdRegex);
    if (!matched || matched.index > 12) continue;
    const beforeId = effectiveContent.slice(0, matched.index);
    if (/[^*_\s`[]/.test(beforeId)) continue;
    const id = matched.id;
    if (headingIds.has(id) || tableIds.has(id)) {
      capturedLines.add(i);
      continue;
    }
    const title = effectiveContent
      .slice(matched.index + id.length)
      .replace(/^[\s\]`*_:\-|]+/, '')
      .trim() || id;
    capturedLines.add(i);
    out.push({
      id,
      title,
      rawBody: title,
      priority: 'Standard',
      status: 'Approved',
      sourceFile: relPath,
      line: i + 1,
      origin: 'md-bullet',
      bodySha256: computeRequirementBodySha256(id, title, title),
    });
  }

  out.sort((a, b) => a.line - b.line || cmpCodeUnits(a.id, b.id));
  return out;
}

export function parseSpecsFromText(text, relPath, reqIdRegex) {
  if (isGeneratedSpecTraceExport(text, relPath)) return [];
  const ext = path.extname(toSafeString(relPath)).toLowerCase();
  if (ext === '.json') return parseJsonSpecs(text, relPath, reqIdRegex);
  if (ext === '.csv') return parseCsvSpecs(text, relPath, reqIdRegex);
  if (ext === '.yaml' || ext === '.yml') return parseYamlSpecs(text, relPath, reqIdRegex);
  return parseMarkdownSpecs(text, relPath, reqIdRegex);
}

export function extractReferencesFromText(text, relPath, reqIdRegex) {
  const lines = toSafeString(text).replace(/\r\n/g, '\n').split('\n');
  const refs = [];
  const seen = new Set();

  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i];
    if (!lineText) continue;
    const scanLine = INVISIBLE_UNICODE_RE.test(lineText) ? stripInvisibleUnicode(lineText) : lineText;
    const ids = extractAllReqIds(scanLine, reqIdRegex);
    if (ids.length === 0) continue;
    const isTagged = /@(?:req|spec|verifies|traces)\b/i.test(scanLine);
    for (const reqId of ids) {
      const key = `${reqId}\0${i + 1}`;
      if (seen.has(key)) continue;
      seen.add(key);
      refs.push({
        reqId,
        file: relPath,
        line: i + 1,
        annotationType: isTagged ? 'annotated' : 'reference',
      });
    }
  }
  return refs;
}

function collectFilesInPath(targetRealPath, rootRelPrefix, options, budget, notices) {
  let rootStat;
  try {
    rootStat = fs.lstatSync(targetRealPath);
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Cannot inspect path "${rootRelPrefix}": ${err?.code || 'stat error'}` };
  }
  if (rootStat.isSymbolicLink()) {
    return { ok: false, exitCode: 2, error: `Target path "${rootRelPrefix}" must not be a symbolic link.` };
  }

  const excludedFiles = options.excludedAbsPaths || null;
  const excludedDirs = options.excludedDirs || null;

  const candidates = [];
  if (rootStat.isFile()) {
    if (excludedFiles && excludedFiles.has(targetRealPath)) {
      return { ok: true, candidates: [] };
    }
    const relPosix = normalizePosix(rootRelPrefix);
    const ext = path.extname(targetRealPath).toLowerCase();
    if (options.extensions && !options.extensions.has(ext)) {
      return { ok: true, candidates: [] };
    }
    if (!options.extensions && BINARY_ASSET_EXTENSIONS.has(ext)) {
      budget.binarySkippedCount += 1;
      return { ok: true, candidates: [] };
    }
    if (options.glob && !matchSimpleGlob(options.glob, relPosix) && !matchSimpleGlob(options.glob, path.posix.basename(relPosix))) {
      return { ok: true, candidates: [] };
    }
    if (budget.remaining <= 0) {
      budget.truncated = true;
      budget.truncatedByFiles = true;
      return { ok: true, candidates: [] };
    }
    budget.remaining -= 1;
    budget.scannedFiles += 1;
    candidates.push({ absPath: targetRealPath, relPath: relPosix });
    return { ok: true, candidates };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, exitCode: 2, error: `Path "${rootRelPrefix}" must be a regular file or directory.` };
  }

  const realRoot = fs.realpathSync(targetRealPath);
  const visitedDirs = new Set();

  let pathDepthTruncated = false;
  let walkError = null;

  function walk(absDir, depth) {
    if (walkError || budget.truncatedByFiles) return;
    if (depth > MAX_DIR_DEPTH) {
      budget.truncated = true;
      budget.truncatedByDepth = true;
      if (!pathDepthTruncated) {
        pathDepthTruncated = true;
        notices.push(`Stopped discovery in ${options.label} after maximum directory depth (${MAX_DIR_DEPTH}).`);
      }
      return;
    }
    let realDir;
    try {
      realDir = fs.realpathSync(absDir);
    } catch (err) {
      const relErr = normalizePosix(path.relative(realRoot, absDir));
      walkError = {
        ok: false,
        exitCode: 2,
        error: `Cannot resolve directory in ${options.label} "${relErr || '.'}": ${err?.code || 'access error'}.`,
      };
      return;
    }
    if (!isWithinRealDir(realRoot, realDir)) {
      notices.push(`Skipped symlink directory escaping root: "${normalizePosix(path.relative(realRoot, absDir))}".`);
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      const relErr = normalizePosix(path.relative(realRoot, absDir));
      walkError = {
        ok: false,
        exitCode: 2,
        error: `Cannot read directory in ${options.label} "${relErr || '.'}": ${err?.code || 'read error'}.`,
      };
      return;
    }
    entries.sort((a, b) => cmpCodeUnits(a.name, b.name));

    for (const ent of entries) {
      if (walkError || budget.truncatedByFiles) return;
      const full = path.join(absDir, ent.name);
      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch (err) {
        const relErr = normalizePosix(path.relative(realRoot, full));
        walkError = {
          ok: false,
          exitCode: 2,
          error: `Cannot inspect entry in ${options.label} "${relErr}": ${err?.code || 'stat error'}.`,
        };
        return;
      }
      if (lst.isSymbolicLink()) {
        const relEsc = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped symbolic link inside ${options.label}: "${relEsc}".`);
        continue;
      }
      if (lst.isDirectory()) {
        if (IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) continue;
        if (excludedDirs && excludedDirs.has(full)) continue;
        walk(full, depth + 1);
      } else if (lst.isFile()) {
        if (excludedFiles && excludedFiles.has(full)) continue;
        const innerRel = normalizePosix(path.relative(realRoot, full));
        const fullRel = rootRelPrefix && rootRelPrefix !== '.' ? `${normalizePosix(rootRelPrefix)}/${innerRel}` : innerRel;
        const ext = path.extname(ent.name).toLowerCase();
        if (options.extensions && !options.extensions.has(ext)) {
          continue;
        }
        if (!options.extensions && (BINARY_ASSET_EXTENSIONS.has(ext) || (!KNOWN_TEXT_EXTENSIONS.has(ext) && hasBinaryHeaderPrefix(full)))) {
          if (budget.binarySkippedCount < MAX_BINARY_SKIP_ENTRIES) {
            budget.binarySkippedCount += 1;
          }
          continue;
        }
        if (options.glob && !matchSimpleGlob(options.glob, fullRel) && !matchSimpleGlob(options.glob, innerRel)) {
          continue;
        }
        if (budget.remaining <= 0) {
          budget.truncated = true;
          budget.truncatedByFiles = true;
          return;
        }
        budget.remaining -= 1;
        budget.scannedFiles += 1;
        candidates.push({ absPath: full, relPath: fullRel });
      } else {
        const relNonReg = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped non-regular entry inside ${options.label}: "${relNonReg}".`);
      }
    }
  }

  walk(realRoot, 0);
  if (walkError) return walkError;
  candidates.sort((a, b) => cmpCodeUnits(a.relPath, b.relPath));
  return { ok: true, candidates };
}

/**
 * Scans spec-path, optional tests-path, and optional src-path under a unified file budget.
 * Excludes SpecTrace-generated exports and overlapping spec/test files from source code scanning.
 */
export function scanRepositoryRtm(targets, options = {}) {
  const maxFiles = Math.min(Math.max(1, Number(options.maxFiles || 50)), HARD_MAX_FILES);
  const maxFileBytes = Math.min(Math.max(1024, Number(options.maxFileBytes || DEFAULT_MAX_FILE_BYTES)), HARD_MAX_FILE_BYTES);
  const glob = String(options.glob || '').trim();
  const reqIdRegex = options.reqIdRegex || buildDefaultReqIdRegex();
  const baseExcludedFiles = options.excludedAbsPaths instanceof Set ? options.excludedAbsPaths : new Set();

  const budget = {
    remaining: maxFiles,
    scannedFiles: 0,
    binarySkippedCount: 0,
    truncated: false,
    truncatedByFiles: false,
    truncatedByDepth: false,
  };
  const notices = [];

  const specExcludedDirs = new Set();
  if (
    targets.tests &&
    targets.tests.resolved !== targets.spec.resolved &&
    isWithinRealDir(targets.spec.resolved, targets.tests.resolved)
  ) {
    specExcludedDirs.add(targets.tests.resolved);
  }
  if (
    targets.src &&
    targets.src.resolved !== targets.spec.resolved &&
    isWithinRealDir(targets.spec.resolved, targets.src.resolved)
  ) {
    specExcludedDirs.add(targets.src.resolved);
  }

  const specCollect = collectFilesInPath(
    targets.spec.resolved,
    targets.spec.relPrefix,
    { label: 'spec-path', extensions: SPEC_EXTENSIONS, glob, excludedAbsPaths: baseExcludedFiles, excludedDirs: specExcludedDirs },
    budget,
    notices
  );
  if (!specCollect.ok) return specCollect;

  const specFileSet = new Set(specCollect.candidates.map((c) => c.absPath));
  const testsExcludedFiles = new Set([...baseExcludedFiles, ...specFileSet]);
  const testsExcludedDirs = new Set();
  if (
    targets.tests &&
    targets.spec.resolved !== targets.tests.resolved &&
    isWithinRealDir(targets.tests.resolved, targets.spec.resolved)
  ) {
    testsExcludedDirs.add(targets.spec.resolved);
  }

  let testsCandidates = [];
  if (targets.tests && !budget.truncatedByFiles) {
    const testsCollect = collectFilesInPath(
      targets.tests.resolved,
      targets.tests.relPrefix,
      {
        label: 'tests-path',
        extensions: null,
        glob,
        excludedAbsPaths: testsExcludedFiles,
        excludedDirs: testsExcludedDirs,
      },
      budget,
      notices
    );
    if (!testsCollect.ok) return testsCollect;
    testsCandidates = testsCollect.candidates;
  }

  const testsFileSet = new Set(testsCandidates.map((c) => c.absPath));
  const srcExcludedFiles = new Set([...baseExcludedFiles, ...specFileSet, ...testsFileSet]);
  const srcExcludedDirs = new Set();
  if (targets.src) {
    if (targets.spec.resolved !== targets.src.resolved && isWithinRealDir(targets.src.resolved, targets.spec.resolved)) {
      srcExcludedDirs.add(targets.spec.resolved);
    }
    if (
      targets.tests &&
      targets.tests.resolved !== targets.src.resolved &&
      isWithinRealDir(targets.src.resolved, targets.tests.resolved)
    ) {
      srcExcludedDirs.add(targets.tests.resolved);
    }
  }

  let srcCandidates = [];
  if (targets.src && !budget.truncatedByFiles) {
    const srcCollect = collectFilesInPath(
      targets.src.resolved,
      targets.src.relPrefix,
      {
        label: 'src-path',
        extensions: null,
        glob,
        excludedAbsPaths: srcExcludedFiles,
        excludedDirs: srcExcludedDirs,
      },
      budget,
      notices
    );
    if (!srcCollect.ok) return srcCollect;
    srcCandidates = srcCollect.candidates;
  }

  if (budget.truncated) {
    return {
      ok: true,
      truncated: true,
      truncatedByFiles: budget.truncatedByFiles,
      truncatedByDepth: budget.truncatedByDepth,
      scannedFiles: budget.scannedFiles,
      binarySkippedCount: budget.binarySkippedCount,
      requirements: [],
      codeRefs: [],
      testRefs: [],
      duplicateIds: [],
      notices,
    };
  }

  let scannedFiles = 0;
  let binarySkippedCount = budget.binarySkippedCount;
  const reqById = new Map();
  const duplicateIds = [];
  for (const c of specCollect.candidates) {
    const rd = readRegularTextFileBounded(c.absPath, maxFileBytes);
    if (!rd.ok) return rd;
    if (rd.skippedBinary) {
      binarySkippedCount += 1;
      continue;
    }
    if (c.relPath.toLowerCase().endsWith('.json')) {
      if (!rd.text.trim()) {
        return { ok: false, exitCode: 2, error: `Malformed JSON specification "${c.relPath}": file is empty.` };
      }
      try {
        safeJsonParse(rd.text);
      } catch {
        return { ok: false, exitCode: 2, error: `Malformed JSON specification "${c.relPath}".` };
      }
    }
    if (isGeneratedSpecTraceExport(rd.text, c.relPath)) {
      continue;
    }
    let parsedReqs;
    try {
      parsedReqs = parseSpecsFromText(rd.text, c.relPath, reqIdRegex);
    } catch (err) {
      return { ok: false, exitCode: 2, error: `Failed to parse specification "${c.relPath}": ${err?.message || err}` };
    }
    scannedFiles += 1;
    for (const r of parsedReqs) {
      if (reqById.has(r.id)) {
        const existing = reqById.get(r.id);
        const existingRank = originRank(existing.origin);
        const incomingRank = originRank(r.origin);
        if (incomingRank > existingRank) {
          reqById.set(r.id, r);
        } else if (existingRank === 3 && incomingRank === 3) {
          notices.push(
            `Duplicate requirement ID "${r.id}" in "${c.relPath}:${r.line}" (first defined in "${existing.sourceFile}:${existing.line}").`
          );
          duplicateIds.push({
            id: r.id,
            file: c.relPath,
            line: r.line,
            firstFile: existing.sourceFile,
            firstLine: existing.line,
          });
        } else if (existingRank === 2 && incomingRank === 2 && existing.bodySha256 !== r.bodySha256) {
          notices.push(
            `Conflicting table definitions for "${r.id}" in "${existing.sourceFile}:${existing.line}" and "${c.relPath}:${r.line}"; keeping "${existing.sourceFile}".`
          );
          duplicateIds.push({
            id: r.id,
            file: c.relPath,
            line: r.line,
            firstFile: existing.sourceFile,
            firstLine: existing.line,
          });
        } else if (existingRank === 1 && incomingRank === 1 && existing.bodySha256 !== r.bodySha256) {
          notices.push(
            `Duplicate requirement ID "${r.id}" in "${c.relPath}:${r.line}" (first defined in "${existing.sourceFile}:${existing.line}").`
          );
          duplicateIds.push({
            id: r.id,
            file: c.relPath,
            line: r.line,
            firstFile: existing.sourceFile,
            firstLine: existing.line,
          });
        }
      } else {
        reqById.set(r.id, r);
      }
    }
  }

  const codeRefs = [];
  for (const c of srcCandidates) {
    const rd = readRegularTextFileBounded(c.absPath, maxFileBytes);
    if (!rd.ok) return rd;
    if (rd.skippedBinary) {
      binarySkippedCount += 1;
      continue;
    }
    if (isGeneratedSpecTraceExport(rd.text, c.relPath)) {
      continue;
    }
    scannedFiles += 1;
    codeRefs.push(...extractReferencesFromText(rd.text, c.relPath, reqIdRegex));
  }

  const testRefs = [];
  for (const c of testsCandidates) {
    const rd = readRegularTextFileBounded(c.absPath, maxFileBytes);
    if (!rd.ok) return rd;
    if (rd.skippedBinary) {
      binarySkippedCount += 1;
      continue;
    }
    if (isGeneratedSpecTraceExport(rd.text, c.relPath)) {
      continue;
    }
    scannedFiles += 1;
    testRefs.push(...extractReferencesFromText(rd.text, c.relPath, reqIdRegex));
  }

  const requirements = [...reqById.values()]
    .sort((a, b) => cmpCodeUnits(a.id, b.id))
    .map(({ origin: _origin, ...rest }) => rest);
  const sortRefs = (a, b) =>
    cmpCodeUnits(a.reqId, b.reqId) || cmpCodeUnits(a.file, b.file) || a.line - b.line;
  codeRefs.sort(sortRefs);
  testRefs.sort(sortRefs);

  return {
    ok: true,
    truncated: false,
    truncatedByFiles: false,
    truncatedByDepth: false,
    scannedFiles,
    binarySkippedCount,
    requirements,
    codeRefs,
    testRefs,
    duplicateIds,
    notices,
  };
}
