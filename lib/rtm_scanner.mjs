/**
 * Deterministic Bounded Requirements & Verification Link Scanner for RevClamp SpecTrace CI Gate.
 *
 * Security & Determinism Invariants:
 * - Zero external dependencies, pure Node.js 20 ESM, zero shell execution.
 * - Opens every file with O_RDONLY | O_NOFOLLOW + fstatSync regular-file verification + byte cap.
 * - Full-buffer binary detection (buf.includes(0)) skips binary files cleanly without partial reads.
 * - Skips symlinks and rejects directory escapes outside realRoot (recording notices for zero-echo scrubbing).
 * - Static ReDoS guard on custom Pro requirement ID patterns (<= 6 total / <= 2 unbounded quantifiers,
 *   zero nested quantifiers, zero lookarounds/backreferences, zero empty-string matches).
 * - Locale-independent UTF-16 code-unit sorting everywhere.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { safeJsonParse } from './secret_redactor.mjs';

export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
export const HARD_MAX_FILE_BYTES = 10 * 1024 * 1024;
export const HARD_MAX_FILES = 5000;
export const MAX_DIR_DEPTH = 32;
export const MAX_CUSTOM_PATTERN_LEN = 128;

export const DEFAULT_REQ_ID_PATTERN =
  '(?:(?:REQ|SPEC|SRS|USER|SOC2)-\\d{1,7}(?:-[A-Z0-9]{1,12})?|(?:FDA-21CFR|ISO-13485|IEC-62304|ISO-26262)-[A-Z0-9]{1,16}(?:-[A-Z0-9]{1,16})?)';

const IGNORED_DIRS = new Set(['.git', 'node_modules']);
const SPEC_EXTENSIONS = new Set(['.md', '.markdown', '.txt', '.json', '.yaml', '.yml', '.csv']);

export function cmpCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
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

    if (ch !== '^' && ch !== '$') {
      markConsumingAtom();
      unquantifiedSeparators += 1;
    }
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
 * Reads a regular file via O_RDONLY | O_NOFOLLOW + fstatSync with strict per-file byte limit
 * and full-buffer NUL-byte binary detection.
 */
export function readRegularTextFileBounded(absPath, maxFileBytes = DEFAULT_MAX_FILE_BYTES) {
  let fd;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(absPath, flags);
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Cannot open file safely "${absPath}": ${err?.code || err?.message}` };
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, exitCode: 2, error: `Target is not a regular file: "${absPath}".` };
    }
    if (st.size > maxFileBytes) {
      return {
        ok: false,
        exitCode: 2,
        error: `File "${path.basename(absPath)}" (${st.size} bytes) exceeds max-file-bytes limit (${maxFileBytes} bytes).`,
      };
    }
    if (st.size === 0) {
      return { ok: true, skippedBinary: false, sizeBytes: 0, text: '' };
    }
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const bytesRead = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    const slice = offset === st.size ? buf : buf.subarray(0, offset);
    if (slice.includes(0)) {
      return { ok: true, skippedBinary: true, sizeBytes: slice.length, text: '' };
    }
    return { ok: true, skippedBinary: false, sizeBytes: slice.length, text: slice.toString('utf8') };
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Failed reading "${absPath}": ${err?.code || err?.message}` };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

export function normalizeSpecBody(text) {
  return String(text ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .trim();
}

export function computeRequirementBodySha256(id, title, body) {
  const canonical = `${String(id || '').trim()}\n${normalizeSpecBody(title)}\n${normalizeSpecBody(body)}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function extractFirstReqId(text, reqIdRegex) {
  reqIdRegex.lastIndex = 0;
  const m = reqIdRegex.exec(String(text || ''));
  reqIdRegex.lastIndex = 0;
  return m ? m[0] : null;
}

function extractAllReqIds(text, reqIdRegex) {
  const found = [];
  reqIdRegex.lastIndex = 0;
  let m;
  const src = String(text || '');
  while ((m = reqIdRegex.exec(src)) !== null) {
    if (!m[0]) break;
    found.push(m[0]);
  }
  reqIdRegex.lastIndex = 0;
  return found;
}

function parseCsvRows(rawText) {
  const text = String(rawText || '').replace(/^\uFEFF/, '');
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

function parseJsonSpecs(text, relPath, reqIdRegex) {
  const parsed = safeJsonParse(text);
  const list = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.requirements)
      ? parsed.requirements
      : [];
  const out = [];
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!item || typeof item !== 'object') continue;
    const rawId = String(item.id ?? item.reqId ?? item.req_id ?? '').trim();
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (!matchedId || matchedId !== rawId) continue;
    const title = String(item.title ?? item.summary ?? '').trim();
    const body = String(item.body ?? item.description ?? title).trim();
    const priority = String(item.priority ?? item.safetyClass ?? item.safety_class ?? 'Standard').trim() || 'Standard';
    const status = String(item.status ?? 'Approved').trim() || 'Approved';
    out.push({
      id: matchedId,
      title: title || matchedId,
      rawBody: body,
      priority,
      status,
      sourceFile: relPath,
      line: i + 1,
      bodySha256: computeRequirementBodySha256(matchedId, title || matchedId, body),
    });
  }
  return out;
}

function parseCsvSpecs(text, relPath, reqIdRegex) {
  const rows = parseCsvRows(text);
  if (rows.length === 0) return [];
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const idIdx = header.findIndex((h) => h === 'req-id' || h === 'req_id' || h === 'id' || h === 'requirement');
  const titleIdx = header.findIndex((h) => h === 'summary' || h === 'title');
  const statusIdx = header.findIndex((h) => h === 'status');
  const prioIdx = header.findIndex((h) => h === 'priority' || h === 'safety class' || h === 'safety_class' || h === 'class');
  const bodyIdx = header.findIndex((h) => h === 'body' || h === 'description');
  const hasHeader = idIdx !== -1;
  const startRow = hasHeader ? 1 : 0;
  const colId = hasHeader ? idIdx : 0;
  const colTitle = titleIdx !== -1 ? titleIdx : 1;
  const colStatus = statusIdx !== -1 ? statusIdx : 2;
  const colPrio = prioIdx !== -1 ? prioIdx : 3;

  const out = [];
  for (let r = startRow; r < rows.length; r += 1) {
    const cells = rows[r];
    if (!cells || cells.length === 0) continue;
    const rawId = String(cells[colId] ?? '').trim().replace(/^'/, '');
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (!matchedId || matchedId !== rawId) continue;
    const title = String(cells[colTitle] ?? '').trim();
    const status = String(cells[colStatus] ?? 'Approved').trim() || 'Approved';
    const priority = String(cells[colPrio] ?? 'Standard').trim() || 'Standard';
    const body = bodyIdx !== -1 ? String(cells[bodyIdx] ?? '').trim() : title;
    out.push({
      id: matchedId,
      title: title || matchedId,
      rawBody: body || title,
      priority,
      status,
      sourceFile: relPath,
      line: r + 1,
      bodySha256: computeRequirementBodySha256(matchedId, title || matchedId, body || title),
    });
  }
  return out;
}

function unquoteYamlScalar(val) {
  const s = String(val ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseYamlSpecs(text, relPath, reqIdRegex) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const items = [];
  let current = null;
  let blockKey = null;
  let blockIndent = 0;

  const flushCurrent = () => {
    if (!current || !current.id) return;
    const rawId = String(current.id).trim();
    const matchedId = extractFirstReqId(rawId, reqIdRegex);
    if (matchedId && matchedId === rawId) {
      const title = String(current.title || current.summary || matchedId).trim();
      const body = String(current.body || current.description || title).trim();
      items.push({
        id: matchedId,
        title,
        rawBody: body,
        priority: String(current.priority || current.safetyClass || current.safety_class || 'Standard').trim() || 'Standard',
        status: String(current.status || 'Approved').trim() || 'Approved',
        sourceFile: relPath,
        line: current.line || 1,
        bodySha256: computeRequirementBodySha256(matchedId, title, body),
      });
    }
    current = null;
    blockKey = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (blockKey && current && trimmed === '') {
        current[blockKey] = `${current[blockKey] || ''}\n`;
      }
      continue;
    }
    const indent = raw.length - raw.trimStart().length;

    if (blockKey && current) {
      if (indent > blockIndent) {
        current[blockKey] = current[blockKey] ? `${current[blockKey]}\n${trimmed}` : trimmed;
        continue;
      }
      blockKey = null;
    }

    const listStart = raw.match(/^\s*-\s+([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (listStart) {
      flushCurrent();
      current = { line: i + 1 };
      const k = listStart[1].trim();
      const v = listStart[2].trim();
      if (v === '|' || v === '>') {
        blockKey = k;
        blockIndent = indent;
        current[k] = '';
      } else {
        current[k] = unquoteYamlScalar(v);
      }
      continue;
    }

    if (current) {
      const kv = raw.match(/^\s+([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) {
        const k = kv[1].trim();
        const v = kv[2].trim();
        if (v === '|' || v === '>') {
          blockKey = k;
          blockIndent = indent;
          current[k] = '';
        } else {
          current[k] = unquoteYamlScalar(v);
        }
      }
    }
  }
  flushCurrent();
  return items;
}

function parseMarkdownSpecs(text, relPath, reqIdRegex) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  const seenIds = new Set();

  // Pass 1: Heading sections (### REQ-001: Title + multi-line body)
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const hMatch = line.match(/^(#{1,6})\s+(.+)$/);
    if (!hMatch) continue;
    const headingText = hMatch[2].trim();
    const id = extractFirstReqId(headingText, reqIdRegex);
    if (!id || seenIds.has(id)) continue;

    const afterId = headingText
      .slice(headingText.indexOf(id) + id.length)
      .replace(/^[\s:\-\u2014|]+/, '')
      .trim();
    const bodyLines = [];
    let priority = 'Standard';
    let status = 'Approved';
    for (let j = i + 1; j < lines.length; j += 1) {
      const next = lines[j];
      if (/^#{1,6}\s+/.test(next) || /^\s*---+\s*$/.test(next)) break;
      const prioM = next.match(/^\s*[-*]?\s*\**\s*(?:Priority|Safety\s*Class|Class)\s*\**\s*:\s*(.+)$/i);
      if (prioM) priority = prioM[1].replace(/\*+/g, '').trim() || priority;
      const statM = next.match(/^\s*[-*]?\s*\**\s*Status\s*\**\s*:\s*(.+)$/i);
      if (statM) status = statM[1].replace(/\*+/g, '').trim() || status;
      bodyLines.push(next);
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
      bodySha256: computeRequirementBodySha256(id, title, rawBody),
    });
  }

  // Pass 2: Markdown 4-column (or >= 2-column) requirement tables (| REQ-001 | Summary | Status | Priority |)
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed.startsWith('|') || !trimmed.endsWith('|')) continue;
    const cells = trimmed
      .slice(1, -1)
      .split('|')
      .map((c) => c.trim());
    if (cells.length < 2) continue;
    if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
    const firstCellClean = cells[0].replace(/[`*_]/g, '').trim();
    const id = extractFirstReqId(firstCellClean, reqIdRegex);
    if (!id || id !== firstCellClean || seenIds.has(id)) continue;

    const title = (cells[1] || id).trim();
    const status = (cells[2] || 'Approved').trim() || 'Approved';
    const priority = (cells[3] || 'Standard').trim() || 'Standard';
    const rawBody = cells.slice(1).join(' | ');
    seenIds.add(id);
    out.push({
      id,
      title,
      rawBody,
      priority,
      status,
      sourceFile: relPath,
      line: i + 1,
      bodySha256: computeRequirementBodySha256(id, title, rawBody),
    });
  }

  // Pass 3: Bullet items (- **REQ-001**: Summary text)
  for (let i = 0; i < lines.length; i += 1) {
    const bMatch = lines[i].match(/^\s*[-*+]\s+(.+)$/);
    if (!bMatch) continue;
    const content = bMatch[1].trim();
    const id = extractFirstReqId(content, reqIdRegex);
    if (!id || seenIds.has(id)) continue;
    // Require ID near start of bullet (within first 12 chars allowing bold/backticks)
    if (content.indexOf(id) > 12) continue;
    const title = content
      .slice(content.indexOf(id) + id.length)
      .replace(/^[\s`*_:\-|]+/, '')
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
      bodySha256: computeRequirementBodySha256(id, title, title),
    });
  }

  return out;
}

export function parseSpecsFromText(text, relPath, reqIdRegex) {
  const ext = path.extname(relPath).toLowerCase();
  if (ext === '.json') return parseJsonSpecs(text, relPath, reqIdRegex);
  if (ext === '.csv') return parseCsvSpecs(text, relPath, reqIdRegex);
  if (ext === '.yaml' || ext === '.yml') return parseYamlSpecs(text, relPath, reqIdRegex);
  return parseMarkdownSpecs(text, relPath, reqIdRegex);
}

export function extractReferencesFromText(text, relPath, reqIdRegex) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const refs = [];
  const seen = new Set();

  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i];
    const ids = extractAllReqIds(lineText, reqIdRegex);
    if (ids.length === 0) continue;
    const isTagged = /@(?:req|spec|verifies|traces)\b/i.test(lineText);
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
    return { ok: false, exitCode: 2, error: `Cannot inspect path "${targetRealPath}": ${err?.code || err?.message}` };
  }
  if (rootStat.isSymbolicLink()) {
    return { ok: false, exitCode: 2, error: `Target path "${rootRelPrefix}" must not be a symbolic link.` };
  }

  const candidates = [];
  if (rootStat.isFile()) {
    if (options.extensions && !options.extensions.has(path.extname(targetRealPath).toLowerCase())) {
      return { ok: true, candidates: [] };
    }
    if (budget.remaining <= 0) {
      budget.truncated = true;
      return { ok: true, candidates: [] };
    }
    budget.remaining -= 1;
    budget.scannedFiles += 1;
    candidates.push({ absPath: targetRealPath, relPath: normalizePosix(rootRelPrefix) });
    return { ok: true, candidates };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, exitCode: 2, error: `Path "${rootRelPrefix}" must be a regular file or directory.` };
  }

  const realRoot = fs.realpathSync(targetRealPath);
  const visitedDirs = new Set();

  function walk(absDir, depth) {
    if (depth > MAX_DIR_DEPTH || budget.truncated) return;
    let realDir;
    try {
      realDir = fs.realpathSync(absDir);
    } catch {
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
    } catch {
      return;
    }
    entries.sort((a, b) => cmpCodeUnits(a.name, b.name));

    for (const ent of entries) {
      if (budget.truncated) return;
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
        if (IGNORED_DIRS.has(ent.name)) continue;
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
          return;
        }
        budget.remaining -= 1;
        budget.scannedFiles += 1;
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

  const budget = { remaining: maxFiles, scannedFiles: 0, truncated: false };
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
  if (targets.src && !budget.truncated) {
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
  if (targets.tests && !budget.truncated) {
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
      scannedFiles: budget.scannedFiles,
      binarySkippedCount,
      requirements: [],
      codeRefs: [],
      testRefs: [],
      notices,
    };
  }

  const reqById = new Map();
  for (const c of specCollect.candidates) {
    const rd = readRegularTextFileBounded(c.absPath, maxFileBytes);
    if (!rd.ok) return rd;
    if (rd.skippedBinary) {
      binarySkippedCount += 1;
      continue;
    }
    let parsedReqs;
    try {
      parsedReqs = parseSpecsFromText(rd.text, c.relPath, reqIdRegex);
    } catch (err) {
      return { ok: false, exitCode: 2, error: `Failed to parse specification "${c.relPath}": ${err?.message || err}` };
    }
    for (const r of parsedReqs) {
      if (!reqById.has(r.id)) {
        reqById.set(r.id, r);
      } else {
        notices.push(`Duplicate requirement ID "${r.id}" in "${c.relPath}" (first defined in "${reqById.get(r.id).sourceFile}").`);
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
    testRefs.push(...extractReferencesFromText(rd.text, c.relPath, reqIdRegex));
  }

  const requirements = [...reqById.values()].sort((a, b) => cmpCodeUnits(a.id, b.id));
  const sortRefs = (a, b) =>
    cmpCodeUnits(a.reqId, b.reqId) || cmpCodeUnits(a.file, b.file) || a.line - b.line;
  codeRefs.sort(sortRefs);
  testRefs.sort(sortRefs);

  return {
    ok: true,
    truncated: false,
    scannedFiles: budget.scannedFiles,
    binarySkippedCount,
    requirements,
    codeRefs,
    testRefs,
    notices,
  };
}
