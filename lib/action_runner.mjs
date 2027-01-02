/**
 * Pure zero-dependency GitHub Action engine for RevClamp SpecTrace CI Gate.
 *
 * Security & Zero-Egress Invariants:
 * - Zero shell/bash invocation (100% pure Node.js 20 ESM).
 * - Immediately emits ::add-mask:: (with workflow-command escaping) for INPUT_LICENSE-KEY,
 *   INPUT_LICENSE_KEY, REVCLAMP_LICENSE_KEY, REVCLAVE_LICENSE_KEY, SPECTRACE_LICENSE_JSON,
 *   INPUT_GITHUB-TOKEN, INPUT_GITHUB_TOKEN, GITHUB_TOKEN, contained license-file, and contained
 *   signing-key-file secrets (including JWK private scalars) BEFORE processing.
 * - JSON-aware secret masking prevents corrupting generic JSON fields in RTM JSON or SARIF.
 * - Strict zero-echo guarantee: scrubbed secrets and env secrets are redacted BEFORE
 *   HTML/Markdown escaping, BEFORE OWASP CSV neutralization, and BEFORE final UTF-8 truncation
 *   (<= 1 MiB summary, <= 64 KiB PR comment).
 * - Zero outbound network calls by default (fetch-pr-metadata=false, post-pr-comment=false).
 * - Strict GITHUB_API_URL pre-URL traversal + full 8-hextet IPv6 2000::/3 SSRF allowlist +
 *   redirect: 'error' + bounded 1..10 page same-origin Link pagination + timeout <= 10s.
 * - Per-segment lstatSync + O_NOFOLLOW containment; collectAllowedRoots omits os.tmpdir() whenever
 *   GITHUB_WORKSPACE or RUNNER_TEMP is configured.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  normalizePrivateKeyObject,
  verifyOfflineLicense,
} from './license_engine.mjs';
import {
  ALLOWED_POLICY_KEYS,
  ALLOWED_WAIVER_KEYS,
  NON_WAIVABLE_RULES,
  WAIVABLE_RULES,
  buildTraceabilityMatrix,
  formatOwaspCsv,
  formatSarif,
  formatTerminal,
} from './rtm_engine.mjs';
import {
  DEFAULT_MAX_FILE_BYTES,
  HARD_MAX_FILE_BYTES,
  HARD_MAX_FILES,
  buildDefaultReqIdRegex,
  readBoundedRegularBytes,
  scanRepositoryRtm,
  validateCustomReqIdRegex,
} from './rtm_scanner.mjs';
import {
  DANGEROUS_KEYS,
  parseStrictIsoTimestampMs,
  redactReleaseText,
  safeJsonParse,
  safePercentDecodeBounded,
  stripBidiControls,
  stripInvisibleUnicode,
  toSafeString,
} from './secret_redactor.mjs';

export const ACTION_VERSION = '1.0.4';
export const FREE_MAX_FILES = 50;
export const MAX_STEP_SUMMARY_BYTES = 1024 * 1024;
export const MAX_PR_COMMENT_BYTES = 65536;
export const PR_COMMENT_MARKER = '<!-- revclamp-spectrace-ci-gate -->';
export const GENERATED_MD_MARKER = '<!-- spectrace-generated-export: true -->';
export const MAX_ANNOTATIONS = 10;
export const GITHUB_API_TIMEOUT_MS = 10000;
export const GITHUB_API_MAX_RETRIES = 3;
export const GITHUB_API_MAX_PAGES = 10;
export const MAX_GITHUB_API_RESPONSE_BYTES = 2 * 1024 * 1024;

const PRICING_URL = 'https://spectrace-cli.revclamp.com/#pricing';
const SAFE_REPO_RE = /^(?!\.{1,2}\/)[A-Za-z0-9._-]+\/(?!\.{1,2}$)[A-Za-z0-9._-]+$/;
const SAFE_OUTPUT_KEY_RE = /^[a-z0-9_-]+$/;
const SIMPLE_OUTPUT_VAL_RE = /^[A-Za-z0-9_./:+=-]*$/;
const SENSITIVE_JSON_KEY_RE = /(?:token|secret|password|apikey|privatekey|^d$)/i;
const JWK_PRIVATE_KEY_FIELDS = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']);

export function escapeWorkflowData(input) {
  return stripBidiControls(String(input ?? ''))
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeWorkflowProperty(input) {
  return escapeWorkflowData(input)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeHtmlMarkdown(input) {
  const s = toSafeString(input);
  let cleaned = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code === 0x2028 || code === 0x2029) {
      cleaned += ' ';
      continue;
    }
    if (
      (code >= 0x00 && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x061c ||
      code === 0x200e ||
      code === 0x200f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          cleaned += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    cleaned += s[i];
  }
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\|/g, '&#124;')
    .replace(/`/g, '&#96;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/\(/g, '&#40;')
    .replace(/\)/g, '&#41;');
}

export function truncateUtf8Bytes(text, maxBytes, noticeSuffix) {
  const raw = String(text ?? '');
  if (Buffer.byteLength(raw, 'utf8') <= maxBytes && raw.length <= maxBytes) {
    return raw;
  }
  const suffix = String(noticeSuffix || '\n\n_[Truncated to size limit]_\n');
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const budget = Math.max(0, maxBytes - suffixBytes);
  if (budget === 0) {
    return suffix.slice(0, maxBytes);
  }
  let usedBytes = 0;
  let endIdx = 0;
  for (let i = 0; i < raw.length; ) {
    const cp = raw.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    const chBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (usedBytes + chBytes > budget || endIdx + step + suffix.length > maxBytes) {
      break;
    }
    usedBytes += chBytes;
    endIdx += step;
    i += step;
  }
  return raw.slice(0, endIdx) + suffix;
}

function getActionInput(env, name, defaultValue = '') {
  const ghKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/[ -]/g, '_').toUpperCase()}`;
  const val = env[ghKey] !== undefined ? env[ghKey] : env[altKey];
  if (val === undefined || val === null) return defaultValue;
  const trimmed = String(val).trim();
  return trimmed === '' ? defaultValue : trimmed;
}

function parseBoolInput(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const low = String(val).trim().toLowerCase();
  if (low === 'true' || low === '1' || low === 'yes') return true;
  if (low === 'false' || low === '0' || low === 'no') return false;
  return null;
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

function tryRealPath(p) {
  if (!p) return null;
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

/**
 * Returns canonical allowed root directories.
 * Omits shared os.tmpdir() whenever GITHUB_WORKSPACE or RUNNER_TEMP is configured.
 */
export function collectAllowedRoots(cwd, env, includeTempRoots = true) {
  const roots = [];
  const addRoot = (candidate) => {
    const real = tryRealPath(candidate);
    if (real && !roots.includes(real)) {
      roots.push(real);
    }
  };
  if (env.GITHUB_WORKSPACE) {
    addRoot(env.GITHUB_WORKSPACE);
  } else {
    addRoot(cwd);
  }
  if (includeTempRoots) {
    if (env.RUNNER_TEMP) {
      addRoot(env.RUNNER_TEMP);
    } else if (!env.GITHUB_WORKSPACE) {
      addRoot(os.tmpdir());
    }
  }
  return roots;
}

function walkSegmentsContainment(realBase, canonicalTarget, rawPath, { forbidSymlinks }) {
  const relFromBase = path.relative(realBase, canonicalTarget);
  if (relFromBase === '..' || relFromBase.startsWith('..' + path.sep) || path.isAbsolute(relFromBase)) {
    return { ok: false, error: `Path "${rawPath}" escapes allowed root directory.` };
  }
  const segments = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        break;
      }
      return { ok: false, error: `Cannot inspect path "${rawPath}": ${err?.code || err?.message}` };
    }
    if (lst.isSymbolicLink()) {
      if (forbidSymlinks) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      let realLinkTarget;
      try {
        realLinkTarget = fs.realpathSync(cur);
      } catch {
        return { ok: false, error: `Refusing dangling symbolic link "${rawPath}".` };
      }
      if (!isWithinRealDir(realBase, realLinkTarget)) {
        return { ok: false, error: `Symbolic link "${rawPath}" resolves outside allowed root directory.` };
      }
    }
  }
  return { ok: true, resolved: canonicalTarget };
}

export function resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots = true } = {}) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    const segCheck = walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: false });
    if (!segCheck.ok) return segCheck;
    let realTarget;
    try {
      realTarget = fs.realpathSync(canonicalTarget);
    } catch (err) {
      return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
    }
    if (!isWithinRealDir(baseRoot, realTarget)) {
      return { ok: false, error: `Path "${rawPath}" resolves outside allowed root directory.` };
    }
    return { ok: true, resolved: realTarget };
  }

  const allowedRoots = collectAllowedRoots(cwd, env, allowTempRoots);
  let realTarget;
  try {
    realTarget = fs.realpathSync(rawPath);
  } catch (err) {
    return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
  }
  if (!allowedRoots.some((root) => isWithinRealDir(root, realTarget))) {
    return { ok: false, error: `Absolute path "${rawPath}" is outside allowed workspace/runner roots.` };
  }
  return { ok: true, resolved: realTarget };
}

export function resolveSafeWritePath(rawPath, cwd, env) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Output path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    if (canonicalTarget === baseRoot) {
      return { ok: false, error: `Output path "${rawPath}" cannot overwrite workspace root.` };
    }
    return walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
  }

  const allowedRoots = collectAllowedRoots(cwd, env, true);
  const absTarget = path.resolve(rawPath);
  let anc = absTarget;
  let realAnc = null;
  for (let depth = 0; depth < 64; depth += 1) {
    try {
      const lst = fs.lstatSync(anc);
      if (anc === absTarget && lst.isSymbolicLink()) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      realAnc = fs.realpathSync(anc);
      break;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = path.dirname(anc);
        if (parent === anc) break;
        anc = parent;
        continue;
      }
      return { ok: false, error: `Cannot inspect output path "${rawPath}": ${err?.code || err?.message}` };
    }
  }
  if (!realAnc) {
    return { ok: false, error: `Cannot resolve ancestor for output path "${rawPath}".` };
  }
  const suffix = path.relative(anc, absTarget);
  const canonicalTarget = suffix ? path.join(realAnc, suffix) : realAnc;
  const matchingRoot = allowedRoots.find((root) => isWithinRealDir(root, realAnc));
  if (!matchingRoot) {
    return { ok: false, error: `Absolute output path "${rawPath}" is outside allowed workspace/runner roots.` };
  }
  if (canonicalTarget === matchingRoot) {
    return { ok: false, error: `Output path "${rawPath}" cannot overwrite root directory.` };
  }
  return walkSegmentsContainment(matchingRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
}

function writeSafeOutputFile(filePath, content, scrub) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_TRUNC |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error('Target must be a regular file');
    }
    fs.writeFileSync(fd, scrub(content), 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function buildSecretGuards(env, cwd) {
  const maskLines = [];
  const maskSeen = new Set();
  const scrubTokens = new Set();

  const emitMask = (token) => {
    if (typeof token !== 'string' || token.length < 4 || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(token)) return;
    const escaped = escapeWorkflowData(token);
    if (!maskSeen.has(escaped)) {
      maskSeen.add(escaped);
      maskLines.push(`::add-mask::${escaped}`);
    }
  };

  const registerSecret = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    scrubTokens.add(raw);
    scrubTokens.add(trimmed);

    let parsedObj = null;
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const candidate = safeJsonParse(trimmed);
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
          parsedObj = candidate;
        }
      } catch {
        parsedObj = null;
      }
    }

    if (parsedObj) {
      const compact = JSON.stringify(parsedObj);
      scrubTokens.add(compact);
      emitMask(compact);
      if (!raw.includes('\n') && !raw.includes('\r')) {
        emitMask(trimmed);
      }
      if (typeof parsedObj.signature === 'string' && parsedObj.signature.length >= 4) {
        scrubTokens.add(parsedObj.signature);
        emitMask(parsedObj.signature);
      }
      if (typeof parsedObj.licenseId === 'string' && parsedObj.licenseId.length >= 4) {
        scrubTokens.add(parsedObj.licenseId);
        emitMask(parsedObj.licenseId);
      }
      const isJwk = typeof parsedObj.kty === 'string';
      for (const [k, v] of Object.entries(parsedObj)) {
        if ((SENSITIVE_JSON_KEY_RE.test(k) || (isJwk && JWK_PRIVATE_KEY_FIELDS.has(k))) && typeof v === 'string' && v.length >= 4) {
          scrubTokens.add(v);
          emitMask(v);
        }
      }
      return;
    }

    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t) continue;
      emitMask(t);
      if (t.length >= 8) {
        scrubTokens.add(t);
      }
    }
    if (!raw.includes('\n') && !raw.includes('\r')) {
      emitMask(trimmed);
    }
  };

  registerSecret(env['INPUT_LICENSE-KEY']);
  registerSecret(env.INPUT_LICENSE_KEY);
  registerSecret(env.REVCLAMP_LICENSE_KEY);
  registerSecret(env.REVCLAVE_LICENSE_KEY);
  registerSecret(env.SPECTRACE_LICENSE_JSON);
  registerSecret(env['INPUT_GITHUB-TOKEN']);
  registerSecret(env.INPUT_GITHUB_TOKEN);
  registerSecret(env.GITHUB_TOKEN);

  for (const secretFileRaw of [
    getActionInput(env, 'license-file', '') || String(env.SPECTRACE_LICENSE_PATH || '').trim(),
    getActionInput(env, 'signing-key-file', ''),
  ]) {
    if (!secretFileRaw) continue;
    const safePath = resolveContainedReadPath(secretFileRaw, cwd, env, { allowTempRoots: true });
    if (safePath.ok) {
      const rd = readBoundedRegularBytes(safePath.resolved, 65536);
      if (rd.ok && !rd.skippedBinary && rd.sizeBytes > 0) {
        registerSecret(rd.text);
      }
    }
  }

  for (const token of [...scrubTokens]) {
    if (token.includes('%') && token.length >= 4) {
      const wfEsc = escapeWorkflowData(token);
      if (wfEsc !== token && wfEsc.length >= 6) {
        scrubTokens.add(wfEsc);
      }
      const pctDec = safePercentDecodeBounded(token, 3);
      if (pctDec !== token && pctDec.length >= 6) {
        scrubTokens.add(pctDec);
      }
    }
  }

  let orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);

  const addTransientScrubTokens = (tokenSet) => {
    let changed = false;
    for (const t of tokenSet) {
      if (typeof t === 'string' && t.length >= 6 && !scrubTokens.has(t)) {
        scrubTokens.add(t);
        if (t.includes('%')) {
          const wfEsc = escapeWorkflowData(t);
          if (wfEsc !== t && wfEsc.length >= 6) {
            scrubTokens.add(wfEsc);
          }
          const pctDec = safePercentDecodeBounded(t, 3);
          if (pctDec !== t && pctDec.length >= 6) {
            scrubTokens.add(pctDec);
          }
        }
        changed = true;
      }
    }
    if (changed) {
      orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);
    }
  };

  const scrub = (text) => {
    let out = String(text ?? '');
    for (const token of orderedScrub) {
      if (out.includes(token)) {
        out = out.split(token).join('[REDACTED]');
      }
    }
    return out;
  };

  const scrubJsonSerialized = (jsonText) => {
    let out = String(jsonText ?? '');
    for (const token of orderedScrub) {
      const escaped = JSON.stringify(token).slice(1, -1);
      if (escaped.length >= 4 && out.includes(escaped)) {
        out = out.split(escaped).join('[REDACTED]');
      }
    }
    return out;
  };

  return { maskLines, scrub, scrubJsonSerialized, addTransientScrubTokens };
}

export function formatGithubOutputs(outputMap, scrub = (s) => toSafeString(s)) {
  const lines = [];
  for (const [key, rawVal] of Object.entries(outputMap)) {
    if (DANGEROUS_KEYS.has(key) || !SAFE_OUTPUT_KEY_RE.test(key)) {
      throw new Error(`Invalid GITHUB_OUTPUT key: ${key}`);
    }
    const val = stripBidiControls(scrub(toSafeString(rawVal)));
    if (SIMPLE_OUTPUT_VAL_RE.test(val) && !val.includes('\n') && !val.includes('\r')) {
      lines.push(`${key}=${val}`);
    } else {
      let delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      while (val.includes(delim)) {
        delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      }
      lines.push(`${key}<<${delim}`);
      lines.push(val);
      lines.push(delim);
    }
  }
  return lines.join('\n') + '\n';
}

export function buildSafeMarkdownReport(rtm, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_STEP_SUMMARY_BYTES;
  const includeMarker = Boolean(options.includeMarker);
  const scrub = typeof options.scrub === 'function' ? options.scrub : (s) => String(s ?? '');
  const safeCell = (val) => escapeHtmlMarkdown(scrub(val));
  const tierLabel = safeCell(options.tier || 'free');
  const s = rtm.summary;
  const m = rtm.manifest;
  const lines = [];

  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  } else {
    lines.push(GENERATED_MD_MARKER);
  }
  lines.push(`## RevClamp SpecTrace CI Gate: ${rtm.passed ? 'PASS' : 'FAIL'}`);
  lines.push('');
  lines.push(`- **Standards:** ${safeCell(m.complianceStandards)}`);
  lines.push(`- **Matrix SHA-256:** \`${safeCell(rtm.matrixSha256)}\` | **Tier:** \`${tierLabel}\``);
  lines.push(
    `- **Requirements:** ${s.requirementCount} | **Forward Coverage:** ${s.forwardCoveragePct}% (${s.forwardCoveredCount}/${s.requirementCount}) | **Verification Coverage:** ${s.verificationCoveragePct}% (${s.verifiedCount}/${s.requirementCount})`
  );
  lines.push(
    `- **Orphans:** ${s.orphanCount} | **Spec Drift:** ${s.driftedCount} | **Violations:** ${s.violationCount} | **Waived:** ${s.waivedCount}`
  );
  if (m.pullRequest) {
    lines.push(
      `- **Pull Request:** #${m.pullRequest.number ?? 'n/a'} by <code>${safeCell(m.pullRequest.author || 'unknown')}</code> | Linked Requirements: ${m.pullRequest.linkedRequirements.length}`
    );
  }
  if (m.attestationSignature) {
    lines.push(
      `- **Org RTM Signature:** Ed25519 verified (<code>${safeCell(m.attestationSignature.signatureBase64Url.slice(0, 16))}...</code>)`
    );
  }

  if (m.requirements.length > 0) {
    lines.push('');
    lines.push('### Requirements Traceability Matrix');
    lines.push('');
    lines.push('| REQ-ID | Title | Priority | Code Links | Test Links | Drift | Body SHA-256 |');
    lines.push('|---|---|---|---:|---:|---|---|');
    for (const r of m.requirements) {
      lines.push(
        `| <code>${safeCell(r.id)}</code> | ${safeCell(r.title)} | ${safeCell(r.priority)} | ${r.codeLinks.length} | ${r.testLinks.length} | ${r.drifted ? 'DRIFT' : 'OK'} | <code>${safeCell(r.bodySha256.slice(0, 12))}</code> |`
      );
    }
  }

  if (m.orphans.length > 0) {
    lines.push('');
    lines.push('### Orphan Requirement References');
    for (const o of m.orphans) {
      lines.push(`- <code>${safeCell(o.id)}</code> (${safeCell(o.kind)}) in <code>${safeCell(o.file)}:${o.line}</code>`);
    }
  }

  if (m.violations.length > 0) {
    lines.push('');
    lines.push('### Policy Gate Violations');
    for (const v of m.violations) {
      lines.push(
        `- **[${safeCell(v.ruleId)}]** (${safeCell(v.control)}) <code>${safeCell(v.target)}</code>: ${safeCell(v.message)}`
      );
    }
  }

  if (options.notices && options.notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of options.notices) {
      lines.push(`- ${safeCell(n)}`);
    }
  }

  lines.push('');
  const scrubbedMd = stripBidiControls(scrub(lines.join('\n')));
  return truncateUtf8Bytes(
    scrubbedMd,
    maxBytes,
    `\n\n_[SpecTrace RTM report truncated to ${maxBytes} bytes limit]_\n`
  );
}

function parseIpv6ToHextets(rawHost) {
  if (!rawHost || rawHost.includes('%')) return null;
  let addr = rawHost.toLowerCase();
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = addr.slice(lastColon + 1);
    if (net.isIP(ipv4Tail) !== 4) return null;
    const octets = ipv4Tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = (octets[0] << 8) | octets[1];
    const lo = (octets[2] << 8) | octets[3];
    addr = `${addr.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const dblIdx = addr.indexOf('::');
  if (dblIdx !== -1 && addr.indexOf('::', dblIdx + 2) !== -1) return null;

  let groups;
  if (dblIdx !== -1) {
    const leftRaw = addr.slice(0, dblIdx);
    const rightRaw = addr.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(':') : [];
    const right = rightRaw ? rightRaw.split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) return null;
  }

  const out = new Uint16Array(8);
  for (let i = 0; i < 8; i += 1) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = parseInt(groups[i], 16);
  }
  return out;
}

function isForbiddenApiHost(hostname) {
  const h = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    const parts = h.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipVer === 6 || h.includes(':')) {
    const hextets = parseIpv6ToHextets(h);
    if (!hextets) return true;
    // Allow ONLY Global Unicast 2000::/3 (blocks ::, ::1, ::127.0.0.1, ::169.254.169.254, ::ffff:*, 64:ff9b::, 100::, fc00::/7, fe80::/10, ff00::/8)
    if ((hextets[0] & 0xe000) !== 0x2000) return true;
    // Reject special-use ranges inside 2000::/3: 6to4 (2002::/16), Teredo (2001::/32), Documentation (2001:db8::/32, 3fff::/20), Benchmarking (2001:2::/48)
    if (hextets[0] === 0x2002) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0000) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0002 && hextets[2] === 0x0000) return true;
    if (hextets[0] === 0x3fff && (hextets[1] & 0xf000) === 0x0000) return true;
    return false;
  }
  return false;
}

export function validateGithubApiUrl(rawUrl) {
  const rawStr = toSafeString(rawUrl || 'https://api.github.com').trim();
  const decodedRaw = safePercentDecodeBounded(rawStr, 3);
  if (
    /(?:^|[\\/])(?:\.\.|%2e%2e|%2e\.|\.%2e)(?:$|[\\/?#])/i.test(rawStr) ||
    /%2e%2e|%2f|%5c/i.test(rawStr) ||
    /(?:^|[\\/])\.\.(?:$|[\\/?#])/.test(decodedRaw)
  ) {
    return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
  }
  let u;
  try {
    u = new URL(rawStr);
  } catch {
    return { ok: false, reason: 'Invalid GITHUB_API_URL format' };
  }
  if (u.protocol !== 'https:') {
    return { ok: false, reason: 'GITHUB_API_URL must use https://' };
  }
  if (u.username || u.password) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain credentials' };
  }
  if (u.search || u.hash) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain query parameters or fragments' };
  }
  for (const seg of u.pathname.split('/')) {
    let dec = seg;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      return { ok: false, reason: 'GITHUB_API_URL contains invalid percent-encoding' };
    }
    const cleanSeg = stripInvisibleUnicode(dec).trim();
    const deepDec = safePercentDecodeBounded(dec, 2);
    if (
      seg === '..' ||
      cleanSeg === '..' ||
      stripInvisibleUnicode(deepDec).trim() === '..' ||
      dec.includes('/') ||
      dec.includes('\\') ||
      deepDec.includes('/') ||
      deepDec.includes('\\')
    ) {
      return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
    }
  }
  if (isForbiddenApiHost(u.hostname)) {
    return { ok: false, reason: 'GITHUB_API_URL targets a forbidden loopback, private, NAT64, or link-local host' };
  }
  const basePath = u.pathname.replace(/\/+$/, '');
  return { ok: true, origin: u.origin, basePath, base: `${u.origin}${basePath}` };
}

function parseNextLinkUrl(linkHeader, expectedOrigin, expectedPathname) {
  if (!linkHeader || typeof linkHeader !== 'string') return null;
  for (const part of linkHeader.split(',')) {
    const m = part.match(/<([^>]+)>\s*;\s*rel=["']?next["']?/i);
    if (!m) continue;
    let nextUrl;
    try {
      nextUrl = new URL(m[1].trim());
    } catch {
      return null;
    }
    if (
      nextUrl.protocol === 'https:' &&
      nextUrl.origin === expectedOrigin &&
      nextUrl.pathname === expectedPathname &&
      !nextUrl.username &&
      !nextUrl.password
    ) {
      return nextUrl.toString();
    }
    return null;
  }
  return null;
}

function resolvePullRequestNumber(env) {
  if (env.GITHUB_EVENT_PATH) {
    try {
      const rd = readBoundedRegularBytes(env.GITHUB_EVENT_PATH, 5 * 1024 * 1024);
      if (rd.ok && !rd.skippedBinary && rd.sizeBytes > 0) {
        const ev = safeJsonParse(rd.text);
        const num = Number(ev?.pull_request?.number ?? ev?.issue?.number ?? ev?.number);
        if (Number.isInteger(num) && num > 0) return num;
      }
    } catch {
      // fallback to GITHUB_REF
    }
  }
  const refMatch = toSafeString(env.GITHUB_REF).match(/^refs\/pull\/(\d+)\//);
  return refMatch ? Number(refMatch[1]) : null;
}

async function cancelResponseBody(resp) {
  if (typeof resp?.body?.cancel === 'function') {
    try {
      await resp.body.cancel();
    } catch (cancelErr) {
      void cancelErr;
    }
  }
}

async function readBoundedResponseJson(resp, maxBytes = MAX_GITHUB_API_RESPONSE_BYTES) {
  const contentLengthRaw = resp?.headers?.get?.('content-length');
  if (typeof contentLengthRaw === 'string' && contentLengthRaw.trim() !== '') {
    const trimmedLen = contentLengthRaw.trim();
    if (!/^\d+$/.test(trimmedLen)) {
      await cancelResponseBody(resp);
      throw new Error('GitHub API returned invalid Content-Length header');
    }
    const contentLength = Number(trimmedLen);
    if (!Number.isSafeInteger(contentLength) || contentLength > maxBytes) {
      await cancelResponseBody(resp);
      throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
        code: 'RESPONSE_TOO_LARGE',
      });
    }
  }

  if (typeof resp?.body?.getReader === 'function') {
    const reader = resp.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : Buffer.from(value);
        totalBytes += chunk.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
            code: 'RESPONSE_TOO_LARGE',
          });
        }
        chunks.push(chunk);
      }
      const raw = Buffer.concat(chunks, totalBytes).toString('utf8');
      return safeJsonParse(raw);
    } finally {
      reader.releaseLock?.();
    }
  }

  if (typeof resp?.text === 'function') {
    const raw = await resp.text();
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
        code: 'RESPONSE_TOO_LARGE',
      });
    }
    return safeJsonParse(raw);
  }

  const parsed = await resp.json();
  const serialized = JSON.stringify(parsed ?? null);
  if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
    throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
      code: 'RESPONSE_TOO_LARGE',
    });
  }
  return safeJsonParse(serialized);
}

async function boundedGithubFetch(fetchImpl, url, init) {
  let lastErr = 'GitHub API request failed';
  for (let attempt = 1; attempt <= GITHUB_API_MAX_RETRIES; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), GITHUB_API_TIMEOUT_MS);
    timer.unref?.();
    try {
      const resp = await fetchImpl(url, { ...init, redirect: 'error', signal: controller.signal });
      if (resp?.type === 'opaqueredirect') {
        await cancelResponseBody(resp);
        return { ok: false, status: 0, error: 'GitHub API redirect blocked' };
      }
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, response: resp };
      }
      if (resp.status >= 400 && resp.status < 500 && resp.status !== 429) {
        await cancelResponseBody(resp);
        return { ok: false, status: resp.status, error: `GitHub API returned HTTP ${resp.status}` };
      }
      await cancelResponseBody(resp);
      lastErr = `GitHub API transient HTTP ${resp.status}`;
    } catch (err) {
      lastErr =
        err?.name === 'AbortError'
          ? `GitHub API timed out (${GITHUB_API_TIMEOUT_MS}ms)`
          : redactReleaseText(toSafeString(err?.message || 'network error')).redactedText || 'network error';
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 0, error: lastErr };
}

function isSafeRepoSlug(repo) {
  if (!SAFE_REPO_RE.test(repo)) return false;
  const [ownerSeg, repoSeg] = repo.split('/');
  return ownerSeg !== '.' && ownerSeg !== '..' && repoSeg !== '.' && repoSeg !== '..';
}

async function fetchPrMetadataFromApi({ env, token, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  if (!isSafeRepoSlug(repo)) return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) return { ok: false, skipped: true, reason: 'No pull request number found' };
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) return { ok: false, skipped: false, reason: apiCheck.reason };

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-spectrace-github-action/${ACTION_VERSION}`,
  };

  const prRes = await boundedGithubFetch(fetchImpl, `${apiCheck.base}/repos/${repo}/pulls/${prNumber}`, {
    method: 'GET',
    headers,
  });
  if (!prRes.ok) return { ok: false, skipped: false, reason: prRes.error };
  let prJson;
  try {
    prJson = await readBoundedResponseJson(prRes.response, MAX_GITHUB_API_RESPONSE_BYTES);
  } catch (err) {
    if (err?.code === 'RESPONSE_TOO_LARGE') {
      return { ok: false, skipped: false, reason: err.message };
    }
    return { ok: false, skipped: false, reason: 'GitHub API returned non-JSON PR response' };
  }
  if (!prJson || typeof prJson !== 'object' || Array.isArray(prJson)) {
    return { ok: false, skipped: false, reason: 'GitHub API returned malformed pull request payload (expected JSON object).' };
  }

  return {
    ok: true,
    prMetadata: {
      number: prNumber,
      title: typeof prJson.title === 'string' ? prJson.title : '',
      body: typeof prJson.body === 'string' ? prJson.body : '',
      author: typeof prJson.user?.login === 'string' ? prJson.user.login : '',
    },
  };
}

async function upsertPrComment({ env, token, body, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  if (!isSafeRepoSlug(repo)) return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) return { ok: false, skipped: true, reason: 'No pull request number found' };
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) return { ok: false, skipped: false, reason: apiCheck.reason };

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-spectrace-github-action/${ACTION_VERSION}`,
  };

  const commentsPath = `${apiCheck.basePath}/repos/${repo}/issues/${prNumber}/comments`;
  let nextUrl = `${apiCheck.origin}${commentsPath}?per_page=100`;
  let existing = null;

  for (let page = 1; page <= GITHUB_API_MAX_PAGES && nextUrl; page += 1) {
    const listRes = await boundedGithubFetch(fetchImpl, nextUrl, { method: 'GET', headers });
    if (!listRes.ok) return { ok: false, skipped: false, reason: listRes.error };
    let comments;
    try {
      comments = await readBoundedResponseJson(listRes.response, MAX_GITHUB_API_RESPONSE_BYTES);
    } catch (err) {
      if (err?.code === 'RESPONSE_TOO_LARGE') {
        return { ok: false, skipped: false, reason: err.message };
      }
      return { ok: false, skipped: false, reason: 'GitHub API returned non-JSON comment list response' };
    }
    if (!Array.isArray(comments)) {
      return { ok: false, skipped: false, reason: 'GitHub API returned malformed comment list payload (expected JSON array).' };
    }
    const found = comments.find(
      (c) =>
        typeof c?.body === 'string' &&
        c.body.includes(PR_COMMENT_MARKER) &&
        Number.isInteger(c?.id) &&
        c.id > 0
    );
    if (found) {
      existing = found;
      break;
    }
    const linkHeader = listRes.response.headers?.get?.('link') || '';
    nextUrl = parseNextLinkUrl(linkHeader, apiCheck.origin, commentsPath);
  }

  const upsertUrl = existing
    ? `${apiCheck.base}/repos/${repo}/issues/comments/${existing.id}`
    : `${apiCheck.origin}${commentsPath}`;
  const upsertMethod = existing ? 'PATCH' : 'POST';

  const writeRes = await boundedGithubFetch(fetchImpl, upsertUrl, {
    method: upsertMethod,
    headers,
    body: JSON.stringify({ body }),
  });
  if (!writeRes.ok) return { ok: false, skipped: false, reason: writeRes.error };
  await cancelResponseBody(writeRes.response);
  return { ok: true, updated: Boolean(existing), prNumber };
}

function readBoundedJsonFile(rawPath, cwd, env, maxBytes = 5 * 1024 * 1024) {
  const safePath = resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots: true });
  if (!safePath.ok) return safePath;
  const rd = readBoundedRegularBytes(safePath.resolved, maxBytes);
  if (!rd.ok) return { ok: false, error: rd.error };
  if (rd.skippedBinary || rd.sizeBytes === 0) {
    return { ok: false, error: `File "${rawPath}" must be non-empty UTF-8 JSON <= ${maxBytes} bytes.` };
  }
  try {
    const parsed = safeJsonParse(rd.text);
    return { ok: true, data: parsed };
  } catch (err) {
    return { ok: false, error: `Failed to parse JSON file "${rawPath}": ${err?.code || 'invalid JSON'}` };
  }
}

function validatePolicyFileObject(rawPolicy) {
  if (!rawPolicy || typeof rawPolicy !== 'object' || Array.isArray(rawPolicy)) {
    return { ok: false, error: 'policy-file must be a JSON object.' };
  }
  const unknownTopKeys = Object.keys(rawPolicy).filter((k) => !ALLOWED_POLICY_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    return {
      ok: false,
      error: `policy-file contains unknown top-level field(s): ${unknownTopKeys.join(', ')}. Supported fields: ${[...ALLOWED_POLICY_KEYS].join(', ')}.`,
    };
  }
  if (rawPolicy.waivers !== undefined) {
    if (!Array.isArray(rawPolicy.waivers)) {
      return { ok: false, error: 'policy-file field "waivers" must be an array of JSON objects.' };
    }
    for (let i = 0; i < rawPolicy.waivers.length; i += 1) {
      const w = rawPolicy.waivers[i];
      if (!w || typeof w !== 'object' || Array.isArray(w)) {
        return { ok: false, error: `policy-file waivers[${i}] must be a JSON object.` };
      }
      const badKeys = Object.keys(w).filter((k) => !ALLOWED_WAIVER_KEYS.has(k));
      if (badKeys.length > 0) {
        return {
          ok: false,
          error: `policy-file waivers[${i}] contains unknown key(s): ${badKeys.join(', ')}. Supported keys: ${[...ALLOWED_WAIVER_KEYS].join(', ')}.`,
        };
      }
      const rawRule = w.ruleId !== undefined ? w.ruleId : w.rule;
      if (typeof rawRule !== 'string' || !rawRule.trim()) {
        return { ok: false, error: `policy-file waivers[${i}].ruleId must be a non-empty rule ID string (ST-001..ST-005).` };
      }
      const normRule = stripInvisibleUnicode(rawRule).trim().toUpperCase();
      if (NON_WAIVABLE_RULES.has(normRule)) {
        return {
          ok: false,
          error: `policy-file waivers[${i}] references non-waivable rule "${normRule}". Waivable rules: ${[...WAIVABLE_RULES].join(', ')}.`,
        };
      }
      if (!WAIVABLE_RULES.has(normRule)) {
        return {
          ok: false,
          error: `policy-file waivers[${i}] references unknown rule "${normRule}". Waivable rules: ${[...WAIVABLE_RULES].join(', ')}.`,
        };
      }
      if (typeof w.target !== 'string' || !stripInvisibleUnicode(w.target).trim()) {
        return {
          ok: false,
          error: `policy-file waivers[${i}].target must be a non-empty requirement ID or target string (wildcard "*" is forbidden).`,
        };
      }
      if (stripInvisibleUnicode(w.target).trim() === '*') {
        return {
          ok: false,
          error: `policy-file waivers[${i}].target must not be wildcard "*"; specify an explicit requirement ID or target.`,
        };
      }
      if (typeof w.owner !== 'string' || !w.owner.trim()) {
        return { ok: false, error: `policy-file waivers[${i}].owner must be a non-empty string.` };
      }
      if (typeof w.reason !== 'string' || !w.reason.trim()) {
        return { ok: false, error: `policy-file waivers[${i}].reason must be a non-empty string.` };
      }
      if (typeof w.expiresAt !== 'string' || !Number.isFinite(parseStrictIsoTimestampMs(w.expiresAt.trim()))) {
        return {
          ok: false,
          error: `policy-file waivers[${i}].expiresAt must be a valid ISO-8601 UTC/offset timestamp (e.g. "2027-06-01T00:00:00Z").`,
        };
      }
      const rawSha = w.bodySha256 !== undefined ? w.bodySha256 : w.sha256;
      if (rawSha !== undefined && rawSha !== null && rawSha !== '') {
        if (typeof rawSha !== 'string' || !/^[a-f0-9]{64}$/i.test(rawSha.trim())) {
          return {
            ok: false,
            error: `policy-file waivers[${i}].bodySha256 must be a valid 64-character hex SHA-256 digest.`,
          };
        }
      }
    }
  }
  return { ok: true, policy: rawPolicy };
}

/**
 * Executes RevClamp SpecTrace CI Gate end-to-end with pure injected I/O.
 */
export async function runSpecTraceAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const nowDate = io.nowDate === undefined ? new Date() : io.nowDate;
  const fetchImpl = io.fetchImpl || globalThis.fetch;

  const { maskLines, scrub, scrubJsonSerialized, addTransientScrubTokens } = buildSecretGuards(env, cwd);
  const logOut = [];
  const logErr = [];
  const scrubAny = (text) => {
    const pre = scrub(String(text ?? ''));
    const red = redactReleaseText(pre);
    if (red.rawSecrets.size > 0) addTransientScrubTokens(red.rawSecrets);
    return scrub(red.redactedText);
  };
  const pushOut = (line) => logOut.push(scrubAny(line));
  const pushErr = (line) => logErr.push(scrubAny(line));
  const emitError = (msg) => pushErr(`::error::${escapeWorkflowData(scrubAny(msg))}`);
  const emitWarning = (msg, props = '') => {
    const safeProps = props ? ` ${props}` : '';
    pushOut(`::warning${safeProps}::${escapeWorkflowData(scrubAny(msg))}`);
  };

  const finalize = (exitCode, outputs = {}, extra = {}) => {
    const cleanOutputs = Object.create(null);
    for (const [k, v] of Object.entries(outputs)) {
      if (DANGEROUS_KEYS.has(k)) continue;
      cleanOutputs[k] = scrubAny(toSafeString(v));
    }
    if (env.GITHUB_OUTPUT) {
      let outFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_OUTPUT), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0) |
          (fs.constants.O_NONBLOCK || 0);
        outFd = fs.openSync(env.GITHUB_OUTPUT, appendFlags, 0o600);
        if (!fs.fstatSync(outFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(outFd, formatGithubOutputs(cleanOutputs, scrubAny), 'utf8');
      } catch (err) {
        emitError(`Failed to write GITHUB_OUTPUT: ${err?.message || err}`);
        exitCode = 2;
      } finally {
        if (outFd !== -1) {
          try {
            fs.closeSync(outFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
    const allStdout = [...maskLines, ...logOut];
    return {
      exitCode,
      stdout: allStdout.length > 0 ? allStdout.join('\n') + '\n' : '',
      stderr: logErr.length > 0 ? logErr.join('\n') + '\n' : '',
      outputs: cleanOutputs,
      ...extra,
    };
  };

  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    emitError('Invalid evaluation clock timestamp (INVALID_CLOCK).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Parse inputs
  const specPathRaw = getActionInput(env, 'spec-path', '');
  const srcPathRaw = getActionInput(env, 'src-path', '');
  const testsPathRaw = getActionInput(env, 'tests-path', '');
  const glob = getActionInput(env, 'glob', '');
  const maxFilesRaw = getActionInput(env, 'max-files', '');
  const maxFilesExplicit = maxFilesRaw !== '';
  const maxFileBytesRaw = getActionInput(env, 'max-file-bytes', String(DEFAULT_MAX_FILE_BYTES));
  const reqIdPatternRaw = getActionInput(env, 'req-id-pattern', '');
  const commitsFileRaw = getActionInput(env, 'commits-file', '');
  const prMetadataFileRaw = getActionInput(env, 'pr-metadata-file', '');
  const baselineRtmRaw = getActionInput(env, 'baseline-rtm', '');
  const requireCodeLink = parseBoolInput(getActionInput(env, 'require-code-link', 'false'), false);
  const requireTestLink = parseBoolInput(getActionInput(env, 'require-test-link', 'true'), true);
  const failOnOrphan = parseBoolInput(getActionInput(env, 'fail-on-orphan', 'true'), true);
  const failOnPolicy = parseBoolInput(getActionInput(env, 'fail-on-policy', 'true'), true);
  const rtmOutRaw = getActionInput(env, 'rtm-out', '');
  const markdownOutRaw = getActionInput(env, 'markdown-out', '');
  const csvOutRaw = getActionInput(env, 'csv-out', '');
  const sarifOutRaw = getActionInput(env, 'sarif-file', '');
  const policyFileRaw = getActionInput(env, 'policy-file', '');
  const signingKeyFileRaw = getActionInput(env, 'signing-key-file', '');
  const writeSummary = parseBoolInput(getActionInput(env, 'write-summary', 'true'), true);
  const fetchPrMeta = parseBoolInput(getActionInput(env, 'fetch-pr-metadata', 'false'), false);
  const postPrComment = parseBoolInput(getActionInput(env, 'post-pr-comment', 'false'), false);
  const githubToken = getActionInput(env, 'github-token', '');

  if (!specPathRaw) {
    pushErr('::error::Missing required input "spec-path".');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (
    requireCodeLink === null ||
    requireTestLink === null ||
    failOnOrphan === null ||
    failOnPolicy === null ||
    writeSummary === null ||
    fetchPrMeta === null ||
    postPrComment === null
  ) {
    pushErr('::error::Invalid boolean input value (expected true or false).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!/^\d+$/.test(maxFileBytesRaw)) {
    emitError(`Invalid max-file-bytes "${maxFileBytesRaw}". Expected integer 1024..${HARD_MAX_FILE_BYTES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const maxFileBytes = Number(maxFileBytesRaw);
  if (!Number.isInteger(maxFileBytes) || maxFileBytes < 1024 || maxFileBytes > HARD_MAX_FILE_BYTES) {
    emitError(`Invalid max-file-bytes "${maxFileBytesRaw}". Expected integer 1024..${HARD_MAX_FILE_BYTES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Static ReDoS validation on custom req-id-pattern ALWAYS runs fail-closed before anything else
  let validatedCustomRegex = null;
  if (reqIdPatternRaw) {
    const rxCheck = validateCustomReqIdRegex(reqIdPatternRaw);
    if (!rxCheck.ok) {
      emitError(rxCheck.error);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    validatedCustomRegex = rxCheck.regex;
  }

  // Optional Pro offline Ed25519 .lic verification (pinned key, zero env pubkey override)
  const licenseInline =
    getActionInput(env, 'license-key', '') ||
    String(env.REVCLAMP_LICENSE_KEY || '').trim() ||
    String(env.REVCLAVE_LICENSE_KEY || '').trim() ||
    String(env.SPECTRACE_LICENSE_JSON || '').trim();
  const licenseFile = getActionInput(env, 'license-file', '') || String(env.SPECTRACE_LICENSE_PATH || '').trim();
  const pubKey = io.publicKey || io.publicKeyPem || undefined;

  let proLicense = null;
  if (licenseFile || licenseInline) {
    let check;
    if (licenseFile) {
      const safeLic = resolveContainedReadPath(licenseFile, cwd, env, { allowTempRoots: true });
      if (!safeLic.ok) {
        emitError(`License file path rejected: ${safeLic.error}`);
        return finalize(2, { passed: 'false', 'exit-code': '2' });
      }
      check = loadAndVerifyLicenseFile(safeLic.resolved, { nowDate, publicKey: pubKey });
    } else {
      check = verifyOfflineLicense(licenseInline, { nowDate, publicKey: pubKey });
    }
    if (!check.valid) {
      emitError(`Pro license verification failed (${check.status}): ${check.error}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    proLicense = check;
    if (check.warning) emitWarning(check.warning);
  }

  const activeTier = proLicense ? proLicense.claims.plan : 'free';
  const tierCap = proLicense ? VALID_PLANS[proLicense.claims.plan].maxFiles : FREE_MAX_FILES;
  if (maxFilesExplicit && !/^\d+$/.test(maxFilesRaw)) {
    emitError(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  const maxFiles = maxFilesExplicit ? Number(maxFilesRaw) : tierCap;
  if (!Number.isInteger(maxFiles) || maxFiles < 1 || maxFiles > HARD_MAX_FILES) {
    emitError(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (!proLicense && maxFilesExplicit && maxFiles > FREE_MAX_FILES) {
    emitError(
      `Free tier is capped at <= ${FREE_MAX_FILES} scanned files (max-files ${maxFiles} rejected). Supply REVCLAMP_LICENSE_KEY, REVCLAVE_LICENSE_KEY, or license-file for Team Annual ($399/yr, <= 2,500 files) or Enterprise Annual ($999/yr, <= 5,000 files) at ${PRICING_URL}.`
    );
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (proLicense && maxFilesExplicit && maxFiles > tierCap) {
    if (activeTier === 'team') {
      emitError(
        `Plan "team" is capped at <= ${tierCap} scanned files (max-files ${maxFiles} rejected). Upgrade to Enterprise Annual ($999/yr, <= 5,000 files) at ${PRICING_URL}.`
      );
    } else {
      emitError(`Plan "${activeTier}" is capped at <= ${tierCap} scanned files (max-files ${maxFiles} rejected).`);
    }
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Resolve spec-path, optional src-path, optional tests-path under strict containment
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realRelBase = tryRealPath(env.GITHUB_WORKSPACE) || realCwd;
  const realRunnerTemp = tryRealPath(env.RUNNER_TEMP);
  const toRelPrefix = (resolvedAbs) => {
    const isDir = (() => {
      try {
        return fs.statSync(resolvedAbs).isDirectory();
      } catch {
        return false;
      }
    })();
    if (resolvedAbs === realRelBase) {
      return '';
    }
    if (isWithinRealDir(realRelBase, resolvedAbs)) {
      return path.relative(realRelBase, resolvedAbs).split(path.sep).join('/');
    }
    if (realRunnerTemp && isWithinRealDir(realRunnerTemp, resolvedAbs)) {
      if (resolvedAbs === realRunnerTemp) {
        return isDir ? '' : path.basename(resolvedAbs);
      }
      return path.relative(realRunnerTemp, resolvedAbs).split(path.sep).join('/');
    }
    return isDir ? '' : path.basename(resolvedAbs);
  };

  const safeSpec = resolveContainedReadPath(specPathRaw, cwd, env, { allowTempRoots: true });
  if (!safeSpec.ok) {
    emitError(safeSpec.error);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  const scanTargets = {
    spec: { resolved: safeSpec.resolved, relPrefix: toRelPrefix(safeSpec.resolved) },
    src: null,
    tests: null,
  };
  if (srcPathRaw) {
    const safeSrc = resolveContainedReadPath(srcPathRaw, cwd, env, { allowTempRoots: true });
    if (!safeSrc.ok) {
      emitError(safeSrc.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    scanTargets.src = { resolved: safeSrc.resolved, relPrefix: toRelPrefix(safeSrc.resolved) };
  }
  if (testsPathRaw) {
    const safeTests = resolveContainedReadPath(testsPathRaw, cwd, env, { allowTempRoots: true });
    if (!safeTests.ok) {
      emitError(safeTests.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    scanTargets.tests = { resolved: safeTests.resolved, relPrefix: toRelPrefix(safeTests.resolved) };
  }

  // Determine Pro-only feature gating (ST-007)
  let proPolicy = null;
  let signingPrivateKey = null;
  let proFeatureViolation = null;
  const activeReqRegex = validatedCustomRegex && proLicense ? validatedCustomRegex : buildDefaultReqIdRegex();

  if ((policyFileRaw || signingKeyFileRaw || reqIdPatternRaw) && !proLicense) {
    proFeatureViolation = `Offline Team Annual ($399/yr) or Enterprise Annual ($999/yr) .lic license required for policy-file waivers, org Ed25519 RTM signing, or custom req-id-pattern (ST-007). See ${PRICING_URL}.`;
  } else {
    if (policyFileRaw) {
      const polRes = readBoundedJsonFile(policyFileRaw, cwd, env, 1024 * 1024);
      if (!polRes.ok) {
        emitError(polRes.error);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const polCheck = validatePolicyFileObject(polRes.data);
      if (!polCheck.ok) {
        emitError(polCheck.error);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      proPolicy = polCheck.policy;
    }
    if (signingKeyFileRaw) {
      const safeKey = resolveContainedReadPath(signingKeyFileRaw, cwd, env, { allowTempRoots: true });
      if (!safeKey.ok) {
        emitError(`Signing key file path rejected: ${safeKey.error}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const rdKey = readBoundedRegularBytes(safeKey.resolved, 65536);
      if (!rdKey.ok || rdKey.skippedBinary || rdKey.sizeBytes === 0) {
        emitError('Failed to load signing-key-file: must be a non-empty regular UTF-8 file <= 64 KiB.');
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      try {
        signingPrivateKey = normalizePrivateKeyObject(rdKey.text);
      } catch (err) {
        emitError(`Invalid signing-key-file: ${err?.message || 'expected Ed25519 PEM or OKP JWK private key'}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
    }
  }

  // Collect resolved output/config file paths to prevent self-ingestion during scanning
  const excludedAbsPaths = new Set();
  for (const outRaw of [rtmOutRaw, markdownOutRaw, csvOutRaw, sarifOutRaw]) {
    if (!outRaw) continue;
    const safeOut = resolveSafeWritePath(outRaw, cwd, env);
    if (safeOut.ok) excludedAbsPaths.add(safeOut.resolved);
  }
  for (const metaRaw of [baselineRtmRaw, policyFileRaw, commitsFileRaw, prMetadataFileRaw, licenseFile, signingKeyFileRaw]) {
    if (!metaRaw) continue;
    const safeMeta = resolveContainedReadPath(metaRaw, cwd, env, { allowTempRoots: true });
    if (safeMeta.ok) excludedAbsPaths.add(safeMeta.resolved);
  }

  // Scan spec, source, and test paths with unified file budget (fail-closed on truncation & duplicates)
  const effectiveMaxFiles = Math.min(maxFiles, tierCap);
  const scanRes = scanRepositoryRtm(scanTargets, {
    excludedAbsPaths,
    glob,
    maxFiles: effectiveMaxFiles,
    maxFileBytes,
    reqIdRegex: activeReqRegex,
  });
  if (!scanRes.ok) {
    emitError(scanRes.error);
    return finalize(scanRes.exitCode || 2, { passed: 'false', 'exit-code': String(scanRes.exitCode || 2), tier: activeTier });
  }
  if (scanRes.truncatedByDepth) {
    emitError('Repository exceeds maximum safe scan depth (32); refusing incomplete RTM scan.');
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (scanRes.truncatedByFiles || scanRes.truncated) {
    if (!proLicense && (!maxFilesExplicit || maxFiles >= FREE_MAX_FILES)) {
      emitError(
        `Free tier is capped at <= ${FREE_MAX_FILES} scanned files (repository exceeds cap). Provide an offline Team Annual ($399/yr, <= 2,500 files) or Enterprise Annual ($999/yr, <= 5,000 files) .lic; see ${PRICING_URL}.`
      );
    } else if (proLicense && (!maxFilesExplicit || maxFiles >= tierCap)) {
      if (proLicense.claims.plan === 'team') {
        emitError(
          `Team Pro tier is capped at <= ${tierCap} scanned files (repository exceeds cap). Upgrade to Enterprise Annual ($999/yr, <= 5,000 files) at ${PRICING_URL} or narrow glob to trace all files.`
        );
      } else {
        emitError(
          `Enterprise Pro tier is capped at <= ${tierCap} scanned files per run (repository exceeds cap). Narrow glob or split scans across runs.`
        );
      }
    } else {
      emitError(
        `Repository exceeds configured max-files limit (${effectiveMaxFiles} files; truncated). Increase max-files or narrow glob to trace all files.`
      );
    }
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (Array.isArray(scanRes.duplicateIds) && scanRes.duplicateIds.length > 0) {
    for (const dup of scanRes.duplicateIds.slice(0, MAX_ANNOTATIONS)) {
      emitError(
        `Duplicate requirement ID "${dup.id}" in "${dup.file}:${dup.line}" (first defined in "${dup.firstFile}:${dup.firstLine}").`
      );
    }
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Scrub discovery notices (for example skipped symlink or non-regular paths) BEFORE any output
  const cleanNotices = (scanRes.notices || []).map((n) => stripBidiControls(scrubAny(n)));

  // Optional commits, PR metadata, and baseline RTM
  let commits = [];
  let prMetadata = null;
  if (commitsFileRaw) {
    const cRes = readBoundedJsonFile(commitsFileRaw, cwd, env);
    if (!cRes.ok) {
      emitError(cRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const isPlainObj = (v) => Boolean(v && typeof v === 'object' && !Array.isArray(v));
    if (Array.isArray(cRes.data)) {
      if (cRes.data.some((item) => !isPlainObj(item))) {
        emitError('commits-file array entries must all be JSON objects.');
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      commits = cRes.data;
    } else if (isPlainObj(cRes.data)) {
      if (cRes.data.commits !== undefined) {
        if (!Array.isArray(cRes.data.commits) || cRes.data.commits.some((item) => !isPlainObj(item))) {
          emitError('commits-file field "commits" must be an array of JSON objects.');
          return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
        }
        commits = cRes.data.commits;
      }
      if (cRes.data.pullRequest !== undefined) {
        if (!isPlainObj(cRes.data.pullRequest)) {
          emitError('commits-file field "pullRequest" must be a JSON object.');
          return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
        }
        prMetadata = cRes.data.pullRequest;
      }
    } else {
      emitError('commits-file must be a JSON array or object.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }

  if (prMetadataFileRaw) {
    const pRes = readBoundedJsonFile(prMetadataFileRaw, cwd, env);
    if (!pRes.ok) {
      emitError(pRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    if (!pRes.data || typeof pRes.data !== 'object' || Array.isArray(pRes.data)) {
      emitError('pr-metadata-file must be a JSON object.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    prMetadata = pRes.data;
  }

  if (fetchPrMeta) {
    if (!githubToken) {
      emitError('Input "fetch-pr-metadata" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const apiPr = await fetchPrMetadataFromApi({ env, token: githubToken, fetchImpl });
    if (apiPr.ok) {
      prMetadata = apiPr.prMetadata;
    } else if (!apiPr.skipped) {
      emitWarning(`PR metadata fetch failed: ${apiPr.reason}`);
    }
  }

  let baselineRtm = null;
  if (baselineRtmRaw) {
    const bRes = readBoundedJsonFile(baselineRtmRaw, cwd, env);
    if (!bRes.ok) {
      emitError(bRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    if (!bRes.data || typeof bRes.data !== 'object' || Array.isArray(bRes.data) || !Array.isArray(bRes.data.requirements)) {
      emitError('Baseline RTM must be a JSON object with a "requirements" array.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const seenBaseIds = new Set();
    for (let i = 0; i < bRes.data.requirements.length; i += 1) {
      const entry = bRes.data.requirements[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        emitError(`Baseline RTM requirements[${i}] must be a JSON object.`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const entryId = typeof entry.id === 'string' ? stripInvisibleUnicode(entry.id).trim() : '';
      const entrySha = typeof entry.bodySha256 === 'string' ? entry.bodySha256.trim() : '';
      if (!entryId || !/^[a-f0-9]{64}$/i.test(entrySha)) {
        emitError(`Baseline RTM requirements[${i}] must define non-empty "id" and 64-hex "bodySha256".`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      if (seenBaseIds.has(entryId)) {
        emitError(`Baseline RTM contains duplicate requirement id "${entryId}".`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      seenBaseIds.add(entryId);
    }
    baselineRtm = bRes.data;
  }

  // Build deterministic canonical RTM & evaluate ST-001..ST-007 (pre-serialization scrubbing)
  let rtm;
  try {
    rtm = buildTraceabilityMatrix({
      baselineRtm,
      codeRefs: scanRes.codeRefs,
      commits,
      failOnOrphan,
      hasProLicense: Boolean(proLicense),
      notices: scanRes.notices,
      prMetadata,
      proFeatureViolation,
      proPolicy,
      reqIdRegex: activeReqRegex,
      repository: String(env.GITHUB_REPOSITORY || '').trim(),
      requireCodeLink,
      requireTestLink,
      requirements: scanRes.requirements,
      scrubSecret: scrub,
      signingPrivateKey,
      testRefs: scanRes.testRefs,
      timestampUtc: nowDate.toISOString(),
    });
  } catch (err) {
    emitError(`RTM build failed: ${err?.message || err}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Register scrubbed secrets for active zero-echo redaction (WITHOUT emitting ::add-mask:: for them)
  addTransientScrubTokens(rtm.rawSecrets);

  if (Array.isArray(rtm.expiredWaivers) && rtm.expiredWaivers.length > 0) {
    const expiredSummary = [...new Set(rtm.expiredWaivers.map((w) => `${w.ruleId}:${w.target}`))].join(', ');
    cleanNotices.push(`Ignored ${rtm.expiredWaivers.length} expired policy waiver(s) (${expiredSummary}).`);
  }

  const licenseBanner = proLicense
    ? `${proLicense.claims.plan.toUpperCase()} (${proLicense.claims.org}, ${proLicense.claims.seats} seats, <= ${tierCap} files)`
    : `Free Core (<= ${FREE_MAX_FILES} files; optional offline .lic unlocks <= 2,500 Team / <= 5,000 Enterprise + org Ed25519 signing)`;

  pushOut(formatTerminal(rtm, licenseBanner, cleanNotices).trimEnd());

  let emittedAnnotations = 0;
  for (const v of rtm.violations) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const titleProp = escapeWorkflowProperty(scrubAny(`SpecTrace ${v.ruleId}`));
    const msg = escapeWorkflowData(scrubAny(`[${v.control}] (${v.target}): ${v.message}`));
    pushOut(`::error title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }

  let emittedNoticeAnnotations = 0;
  for (const notice of cleanNotices) {
    if (emittedNoticeAnnotations >= MAX_ANNOTATIONS) break;
    const titleProp = escapeWorkflowProperty('SpecTrace ScanNotice');
    emitWarning(notice, `title=${titleProp}`);
    emittedNoticeAnnotations += 1;
  }

  // Prepare Markdown RTM pack (scrub BEFORE escape & truncate)
  const markdownPack = buildSafeMarkdownReport(rtm, {
    maxBytes: MAX_STEP_SUMMARY_BYTES,
    includeMarker: false,
    tier: activeTier,
    notices: cleanNotices,
    scrub: scrubAny,
  });

  // Write requested output files via O_NOFOLLOW | O_NONBLOCK + try/catch
  const writtenFiles = { rtm: '', markdown: '', csv: '', sarif: '' };
  if (rtmOutRaw) {
    const p = resolveSafeWritePath(rtmOutRaw, cwd, env);
    if (!p.ok) {
      emitError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, rtm.canonicalJson, scrubJsonSerialized);
      writtenFiles.rtm = rtmOutRaw;
    } catch (err) {
      emitError(`Failed to write RTM JSON "${rtmOutRaw}": ${err?.code || err?.message}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }
  if (markdownOutRaw) {
    const p = resolveSafeWritePath(markdownOutRaw, cwd, env);
    if (!p.ok) {
      emitError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, markdownPack, scrubAny);
      writtenFiles.markdown = markdownOutRaw;
    } catch (err) {
      emitError(`Failed to write Markdown RTM "${markdownOutRaw}": ${err?.code || err?.message}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }
  if (csvOutRaw) {
    const p = resolveSafeWritePath(csvOutRaw, cwd, env);
    if (!p.ok) {
      emitError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      const csvContent = formatOwaspCsv(rtm, scrubAny);
      writeSafeOutputFile(p.resolved, csvContent, scrub);
      writtenFiles.csv = csvOutRaw;
    } catch (err) {
      emitError(`Failed to write CSV RTM "${csvOutRaw}": ${err?.code || err?.message}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }
  if (sarifOutRaw) {
    const p = resolveSafeWritePath(sarifOutRaw, cwd, env);
    if (!p.ok) {
      emitError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatSarif(rtm, ACTION_VERSION, { scrub: scrubAny }), scrubJsonSerialized);
      writtenFiles.sarif = sarifOutRaw;
    } catch (err) {
      emitError(`Failed to write SARIF file "${sarifOutRaw}": ${err?.code || err?.message}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }

  let summaryMarkdown = '';
  if (writeSummary) {
    summaryMarkdown = markdownPack;
    if (env.GITHUB_STEP_SUMMARY) {
      let sumFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_STEP_SUMMARY), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0) |
          (fs.constants.O_NONBLOCK || 0);
        sumFd = fs.openSync(env.GITHUB_STEP_SUMMARY, appendFlags, 0o600);
        if (!fs.fstatSync(sumFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(sumFd, summaryMarkdown, 'utf8');
      } catch (err) {
        emitWarning(`Could not write GITHUB_STEP_SUMMARY: ${err?.message || err}`);
      } finally {
        if (sumFd !== -1) {
          try {
            fs.closeSync(sumFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
  }

  let prCommentBody = null;
  if (postPrComment) {
    if (!githubToken) {
      emitError('Input "post-pr-comment" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    prCommentBody = buildSafeMarkdownReport(rtm, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: activeTier,
      notices: cleanNotices,
      scrub: scrubAny,
    });
    const prRes = await upsertPrComment({ env, token: githubToken, body: prCommentBody, fetchImpl });
    if (!prRes.ok && !prRes.skipped) {
      emitWarning(`PR comment upsert failed: ${prRes.reason}`);
    }
  }

  const hasLicenseGateViolation = rtm.violations.some((v) => v.ruleId === 'ST-007');
  const finalExitCode = hasLicenseGateViolation ? 2 : rtm.passed ? 0 : failOnPolicy ? 1 : 0;
  return finalize(
    finalExitCode,
    {
      passed: rtm.passed ? 'true' : 'false',
      'exit-code': String(finalExitCode),
      tier: activeTier,
      'requirement-count': String(rtm.summary.requirementCount),
      'forward-coverage-pct': String(rtm.summary.forwardCoveragePct),
      'verification-coverage-pct': String(rtm.summary.verificationCoveragePct),
      'orphan-count': String(rtm.summary.orphanCount),
      'drift-count': String(rtm.summary.driftedCount),
      'violation-count': String(rtm.summary.violationCount),
      'matrix-sha256': rtm.matrixSha256,
      'rtm-out': writtenFiles.rtm,
      'markdown-out': writtenFiles.markdown,
      'csv-out': writtenFiles.csv,
      'sarif-file': writtenFiles.sarif,
    },
    { summaryMarkdown, prCommentBody, rtm }
  );
}
