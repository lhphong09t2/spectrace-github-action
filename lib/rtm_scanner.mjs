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
  '(?:(?:REQ|SPEC|SRS|USER|SOC2)-\\d{1,7}(?:-[A-Z0-9]{1,12})?|(?:FDA-21CFR|ISO-13485|IEC-62304|ISO-26262)-[A-Z0-9]{1,16}(?:-[A-Z0-9]{1,16})?)';

const IGNORED_DIRS = new Set(['.git', '.hg', '.svn', 'node_modules']);
const SPEC_EXTENSIONS = new Set(['.md', '.markdown', '.txt', '.json', '.yaml', '.yml', '.csv']);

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

function parseCsvRows(rawText) {
  const text = toSafeString(rawText).replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < text.length && text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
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
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

const STRONG_SPEC_ORIGINS = new Set(['json', 'csv', 'yaml', 'md-frontmatter', 'md-heading']);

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

function parseJsonSpecs(text, relPath, reqIdRegex) {
  let parsed;
  try {
    parsed = safeJsonParse(text);
  } catch {
    return [];
  }
  const list = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.requirements)
      ? parsed.requirements
      : [];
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
    out.push({
      id: matchedId,
      title: title || matchedId,
      rawBody: body || title || matchedId,
      priority,
      status,
      sourceFile: relPath,
      line: i + 1,
      origin: 'json',
      bodySha256: computeRequirementBodySha256(matchedId, title || matchedId, body || title || matchedId),
    });
  }
  return out;
}

function parseCsvSpecs(text, relPath, reqIdRegex) {
  const rows = parseCsvRows(text);
  if (rows.length === 0) return [];
  const header = rows[0].map((h) => normalizeSpecHeader(h));
  const idIdx = header.findIndex((h) => isIdHeader(h));
  const titleIdx = header.findIndex((h) => isTitleHeader(h));
  const statusIdx = header.findIndex((h) => isStatusHeader(h));
  const prioIdx = header.findIndex((h) => isPriorityHeader(h));
  const bodyIdx = header.findIndex((h) => isBodyHeader(h));
  const firstCellClean = stripInvisibleUnicode(toSafeString(rows[0][0])).trim().replace(/^'/, '');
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
    const cells = rows[r];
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
      line: r + 1,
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

const YAML_BLOCK_SCALAR_RE = /^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?$/;

function parseYamlSpecs(text, relPath, reqIdRegex) {
  const lines = toSafeString(text).replace(/\r\n/g, '\n').split('\n');
  const items = [];
  let current = null;
  let blockKey = null;
  let blockIndent = 0;

  const flushCurrent = () => {
    const rawIdField = current ? current.id ?? current.req_id ?? current.reqId ?? current.requirement_id : null;
    if (!current || !rawIdField) {
      current = null;
      blockKey = null;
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
    blockKey = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const indent = raw.length - raw.trimStart().length;

    if (blockKey && current) {
      if (trimmed === '') {
        current[blockKey] = `${current[blockKey] || ''}\n`;
        continue;
      }
      if (indent > blockIndent) {
        current[blockKey] = current[blockKey] ? `${current[blockKey]}\n${trimmed}` : trimmed;
        continue;
      }
      blockKey = null;
    }

    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const scanRaw = INVISIBLE_UNICODE_RE.test(raw) ? stripInvisibleUnicode(raw) : raw;
    const listStart = scanRaw.match(/^([ \t]*-[ \t]+)([A-Za-z0-9_-]+)[ \t]*:[ \t]*(.*)$/);
    if (listStart) {
      flushCurrent();
      current = Object.create(null);
      current.line = i + 1;
      const keyIndent = listStart[1].length;
      const k = listStart[2].trim();
      const v = listStart[3].trim();
      if (!DANGEROUS_KEYS.has(k)) {
        if (YAML_BLOCK_SCALAR_RE.test(v)) {
          blockKey = k;
          blockIndent = keyIndent;
          current[k] = '';
        } else {
          const origColon = raw.indexOf(':');
          const origV = origColon !== -1 ? raw.slice(origColon + 1).trim() : v;
          current[k] = unquoteYamlScalar(origV);
        }
      }
      continue;
    }

    if (current) {
      const kv = scanRaw.match(/^[ \t]+([A-Za-z0-9_-]+)[ \t]*:[ \t]*(.*)$/);
      if (kv) {
        const k = kv[1].trim();
        const v = kv[2].trim();
        if (!DANGEROUS_KEYS.has(k)) {
          if (YAML_BLOCK_SCALAR_RE.test(v)) {
            blockKey = k;
            blockIndent = indent;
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

function parseMarkdownSpecs(text, relPath, reqIdRegex) {
  const lines = toSafeString(text).replace(/\r\n/g, '\n').split('\n');
  const out = [];
  const seenIds = new Set();
  const capturedLines = new Set();
  const fencedLines = computeFencedMarkdownLines(lines, 0);

  // Pass 1: Heading sections (### REQ-001: Title + multi-line body)
  for (let i = 0; i < lines.length; i += 1) {
    if (fencedLines.has(i)) continue;
    const line = lines[i];
    const hMatch = line.match(/^(#{1,6})[ \t]+(.+)$/);
    if (!hMatch) continue;
    const headingText = stripInvisibleUnicode(hMatch[2]).trim();
    const id = extractFirstReqId(headingText, reqIdRegex);
    if (!id || seenIds.has(id)) continue;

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
      if (nextTrim.startsWith('|') && nextTrim.endsWith('|')) break;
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
    seenIds.add(id);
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

  // Pass 2: Header-aware Markdown tables (no positional fallback on headered tables)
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
    if (!id || id !== firstCellClean || seenIds.has(id)) continue;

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
    seenIds.add(id);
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

  // Pass 3: Bullet items (- **REQ-001**: Summary, - [REQ-010] Summary, - [ ] REQ-010 Summary)
  for (let i = 0; i < lines.length; i += 1) {
    if (capturedLines.has(i) || fencedLines.has(i)) continue;
    const lineTrim = lines[i].trim();
    const bMatch = lineTrim.match(/^[-*+][ \t]+(.+)$/);
    if (!bMatch) continue;
    const content = stripInvisibleUnicode(bMatch[1]).trim();
    if (/^\[[^\]]*\]\([^)]*\)/.test(content)) continue;
    const effectiveContent = content.replace(/^\[[ xX]\][ \t]+/, '');
    const matched = extractFirstReqMatch(effectiveContent, reqIdRegex);
    if (!matched || matched.index > 12 || seenIds.has(matched.id)) continue;
    const beforeId = effectiveContent.slice(0, matched.index);
    if (/[^*_\s`[]/.test(beforeId)) continue;
    const id = matched.id;
    const title = effectiveContent
      .slice(matched.index + id.length)
      .replace(/^[\s\]`*_:\-|]+/, '')
      .trim() || id;
    seenIds.add(id);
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

  return out;
}

export function parseSpecsFromText(text, relPath, reqIdRegex) {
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

  const candidates = [];
  if (rootStat.isFile()) {
    const relPosix = normalizePosix(rootRelPrefix);
    if (options.extensions && !options.extensions.has(path.extname(targetRealPath).toLowerCase())) {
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
    candidates.push({ absPath: targetRealPath, relPath: relPosix });
    return { ok: true, candidates };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, exitCode: 2, error: `Path "${rootRelPrefix}" must be a regular file or directory.` };
  }

  const realRoot = fs.realpathSync(targetRealPath);
  const visitedDirs = new Set();

  let pathDepthTruncated = false;

  function walk(absDir, depth) {
    if (budget.truncatedByFiles) return;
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
    } catch {
      const relErr = normalizePosix(path.relative(realRoot, absDir));
      notices.push(`Skipped unreadable directory in ${options.label}: "${relErr || '.'}".`);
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
      notices.push(`Skipped unreadable directory in ${options.label} "${relErr || '.'}": ${err?.code || 'read error'}.`);
      return;
    }
    entries.sort((a, b) => cmpCodeUnits(a.name, b.name));

    for (const ent of entries) {
      if (budget.truncatedByFiles) return;
      const full = path.join(absDir, ent.name);
      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) {
        const relEsc = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped symbolic link inside ${options.label}: "${relEsc}".`);
        continue;
      }
      if (lst.isDirectory()) {
        if (IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) continue;
        walk(full, depth + 1);
      } else if (lst.isFile()) {
        const innerRel = normalizePosix(path.relative(realRoot, full));
        const fullRel = rootRelPrefix && rootRelPrefix !== '.' ? `${normalizePosix(rootRelPrefix)}/${innerRel}` : innerRel;
        if (options.extensions && !options.extensions.has(path.extname(ent.name).toLowerCase())) {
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
        candidates.push({ absPath: full, relPath: fullRel });
      }
    }
  }

  walk(realRoot, 0);
  candidates.sort((a, b) => cmpCodeUnits(a.relPath, b.relPath));
  return { ok: true, candidates };
}

/**
 * Scans spec-path, optional src-path, and optional tests-path under a unified file budget.
 */
export function scanRepositoryRtm(targets, options = {}) {
  const maxFiles = Math.min(Math.max(1, Number(options.maxFiles || 50)), HARD_MAX_FILES);
  const maxFileBytes = Math.min(Math.max(1024, Number(options.maxFileBytes || DEFAULT_MAX_FILE_BYTES)), HARD_MAX_FILE_BYTES);
  const glob = String(options.glob || '').trim();
  const reqIdRegex = options.reqIdRegex || buildDefaultReqIdRegex();

  const budget = {
    remaining: maxFiles,
    scannedFiles: 0,
    truncated: false,
    truncatedByFiles: false,
    truncatedByDepth: false,
  };
  const notices = [];
  let binarySkippedCount = 0;

  const specCollect = collectFilesInPath(
    targets.spec.resolved,
    targets.spec.relPrefix,
    { label: 'spec-path', extensions: SPEC_EXTENSIONS, glob },
    budget,
    notices
  );
  if (!specCollect.ok) return specCollect;

  let srcCandidates = [];
  if (targets.src && !budget.truncatedByFiles) {
    const srcCollect = collectFilesInPath(
      targets.src.resolved,
      targets.src.relPrefix,
      { label: 'src-path', extensions: null, glob },
      budget,
      notices
    );
    if (!srcCollect.ok) return srcCollect;
    srcCandidates = srcCollect.candidates;
  }

  let testsCandidates = [];
  if (targets.tests && !budget.truncatedByFiles) {
    const testsCollect = collectFilesInPath(
      targets.tests.resolved,
      targets.tests.relPrefix,
      { label: 'tests-path', extensions: null, glob },
      budget,
      notices
    );
    if (!testsCollect.ok) return testsCollect;
    testsCandidates = testsCollect.candidates;
  }

  if (budget.truncated) {
    return {
      ok: true,
      truncated: true,
      truncatedByFiles: budget.truncatedByFiles,
      truncatedByDepth: budget.truncatedByDepth,
      scannedFiles: budget.scannedFiles,
      binarySkippedCount,
      requirements: [],
      codeRefs: [],
      testRefs: [],
      notices,
    };
  }

  let scannedFiles = 0;
  const reqById = new Map();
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
          notices.push(`Duplicate requirement ID "${r.id}" in "${c.relPath}" (first defined in "${existing.sourceFile}").`);
        } else if (existingRank === 2 && incomingRank === 2 && existing.bodySha256 !== r.bodySha256) {
          notices.push(
            `Conflicting table definitions for "${r.id}" in "${existing.sourceFile}" and "${c.relPath}"; keeping "${existing.sourceFile}".`
          );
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
    notices,
  };
}
