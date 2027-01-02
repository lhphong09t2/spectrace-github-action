/**
 * Strictly Linear O(n) Zero-Echo Secret Redactor & Safe Parsing Helpers
 * for Requirements Traceability Metadata.
 *
 * Security & Determinism Invariants:
 * - Zero external dependencies, zero console output, pure 7-bit ASCII.
 * - Prototype-pollution-safe JSON parsing (depth <= 128, null-prototype objects, dangerous keys stripped).
 * - Strictly linear O(n) PEM/PuTTY, provider token, Basic/Bearer (0 English prose FP, trailing '.' preserved),
 *   lastIndexOf('@') URL userinfo & query secret, order-independent Azure SAS, and KV/JSON quoted/unquoted redaction.
 * - Invisible-Unicode, bounded 2-pass percent-encoding, and JSON unicode-escape decode probes.
 * - Live-prefix secrets are never exempted by placeholder prefix rules.
 * - Full-buffer NUL, UTF-16/UTF-32 BOM, and fatal UTF-8 binary detection.
 */

export const MAX_JSON_DEPTH = 128;
export const MAX_FINDINGS_PER_FILE = 500;
export const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const INVISIBLE_UNICODE_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]/u;
export const INVISIBLE_UNICODE_GLOBAL_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]+/gu;
export const BIDI_CONTROL_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

const PEM_DASH = '-----';
const PEM_WORD = '[A-Z0-9_]{1,24}(?:-[A-Z0-9_]{1,12}){0,2}';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:${PEM_WORD}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+${PEM_WORD}){0,3}[\\t ]*${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END[\\t ]+(?:${PEM_WORD}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+${PEM_WORD}){0,3}[\\t ]*${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:[^\\r\\n]*'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;

const AWS_KEY_PREFIX_A = ['AK', 'IA'].join('');
const AWS_KEY_PREFIX_B = ['AS', 'IA'].join('');
const GH_PAT_PREFIX = ['github', '_pat_'].join('');
const ATL_PREFIX = ['AT', 'ATT3x'].join('');
const STRIPE_PREFIX_A = ['sk_', 'live_'].join('');
const STRIPE_PREFIX_B = ['rk_', 'live_'].join('');
const SLACK_PREFIX = ['xo', 'x'].join('');

const AWS_KEY_RE = new RegExp(
  `(?<![A-Z0-9])(?:${AWS_KEY_PREFIX_A}|${AWS_KEY_PREFIX_B})[0-9A-Z]{16}(?![A-Z0-9])`,
  'g'
);
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])|${GH_PAT_PREFIX}[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:${ATL_PREFIX})[A-Za-z0-9._:+/=-]{10,512}(?![A-Za-z0-9._:+/=-])`,
  'g'
);
const STRIPE_KEY_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:${STRIPE_PREFIX_A}|${STRIPE_PREFIX_B})[A-Za-z0-9]{16,255}(?![A-Za-z0-9])`,
  'g'
);
const SLACK_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:${SLACK_PREFIX}[bpar]-[A-Za-z0-9-]{14,255})(?![A-Za-z0-9-])`,
  'g'
);
const JWT_RE = /(?<![0-9A-Za-z_-])eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{12,8192}(?![0-9A-Za-z_-])/g;

const LIVE_PREFIX_RE = new RegExp(
  `(?:${AWS_KEY_PREFIX_A}|${AWS_KEY_PREFIX_B})[0-9A-Z]{16}|(?:gh[pousr]_|${GH_PAT_PREFIX})[A-Za-z0-9_]{16,}|(?:${STRIPE_PREFIX_A}|${STRIPE_PREFIX_B})[A-Za-z0-9]{12,}|${ATL_PREFIX}[A-Za-z0-9._:+/=-]{10,}|${SLACK_PREFIX}[bpar]-[A-Za-z0-9-]{14,}|eyJ[A-Za-z0-9_-]{8,4096}\\.eyJ`
);

const BASIC_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Basic)[\t ]+([A-Za-z0-9+/=]{8,}\.*)(?![A-Za-z0-9._~+/=-])/gi;
const BEARER_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Bearer)[\t ]+([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])/gi;

const URL_SCHEMES = new Set([
  'http',
  'https',
  'postgres',
  'postgresql',
  'mysql',
  'mongodb',
  'mongodb+srv',
  'redis',
  'rediss',
  'amqp',
  'amqps',
  'ftp',
  'sftp',
]);
const URL_STOP_CHARS = new Set([' ', '\t', '\r', '\n', '"', "'", '<', '>', ')', ']', '}']);
const SAS_STOP_CHARS = new Set([' ', '\t', '\r', '\n', '"', "'", '<', '>', ')', ']', '}', ',', ';', '?']);
const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'api_key',
  'apikey',
  'secret',
  'client_secret',
  'auth',
  'authorization',
  'password',
  'passwd',
  'sig',
  'signature',
  'jwt',
  'session',
  'sas',
  'sharedaccesssignature',
]);
const AZURE_SAS_COMPANION_KEYS = new Set([
  'sv',
  'se',
  'st',
  'sp',
  'sr',
  'ss',
  'srt',
  'spr',
  'skn',
  'skoid',
  'sktid',
  'skt',
  'ske',
  'sks',
  'skv',
  'sip',
]);

const KV_KEY_HEAD_RE =
  /(?<![A-Za-z0-9_.-])(?:["']?[A-Za-z0-9_.-]{0,128}(?:api_?key|account_?key|shared_?access_?key|secret(?:_?key)?|access_?key|client_?secret|(?:auth_|access_|refresh_|id_)?token|private_?key|webhook_?secret|db_?pass(?:word)?|password|passwd)[A-Za-z0-9_.-]{0,64}["']?[\t ]*[:=][\t ]*)/gi;
const KV_FAST_KEYWORD_RE = /(?:key|secret|token|pass(?:word|wd))/i;
const KV_UNQUOTED_STOP = new Set([' ', '\t', '\r', '\n', '"', "'", ',', ';', '{', '}', '[', ']']);
const KV_SECRET_EXACT_SEGMENTS = new Set([
  'apikey',
  'accountkey',
  'sharedaccesskey',
  'secret',
  'secretkey',
  'accesskey',
  'clientsecret',
  'token',
  'authtoken',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'privatekey',
  'webhooksecret',
  'dbpass',
  'dbpassword',
  'password',
  'passwd',
]);
const KV_COLON_PROSE_DESCRIPTORS = new Set([
  'required',
  'optional',
  'enabled',
  'disabled',
  'managed',
  'rotated',
  'deprecated',
  'enforced',
  'supported',
  'unsupported',
  'configured',
  'unconfigured',
  'removed',
  'updated',
  'added',
  'fixed',
  'ignored',
  'skipped',
  'pending',
  'active',
  'inactive',
  'valid',
  'invalid',
  'verified',
  'unverified',
  'present',
  'absent',
  'missing',
  'available',
  'unavailable',
  'encrypted',
  'hashed',
  'salted',
  'redacted',
  'masked',
  'hidden',
  'public',
  'private',
  'internal',
  'external',
  'default',
  'custom',
  'automatic',
  'manual',
  'legacy',
  'modern',
  'strict',
  'relaxed',
  'expired',
  'revoked',
  'unknown',
  'restricted',
  'minimum',
  'maximum',
  'policy',
  'complexity',
  'length',
  'rotation',
  'expiry',
  'expiration',
  'never',
  'reset',
  'change',
  'manager',
  'management',
  'storage',
  'hashing',
  'strength',
  'requirements',
  'guidelines',
  'standard',
  'standards',
  'stored',
  'validation',
  'enforcement',
  'history',
  'reuse',
  'lockout',
  'recovery',
  'protection',
  'handling',
  'hygiene',
  'criteria',
  'omitted',
  'placeholder',
  'placeholders',
  'empty',
  'blank',
]);
const TECH_PROSE_TOKEN_RE =
  /^(?:oauth2?(?:\.\d+)?|openid(?:\d(?:\.\d+)?)?|oidc(?:\d(?:\.\d+)?)?|pkce|saml2?(?:\.\d+)?|base64(?:url|std)?|b64url|sha-?(?:1|224|256|384|512)|utf-?(?:8|16|32)(?:le|be)?|http(?:s)?\/?[123](?:\.\d+)?|tls-?1(?:\.[0-3])?|ssl-?[23](?:\.0)?|rfc-?\d{3,5}|iso-?\d{4,5}|cve-\d{4}-\d{4,7}|cwe-\d{1,5}|aes-?(?:128|192|256)(?:-[a-z0-9]+)?|rsa-?\d{3,4}|ed25519|x25519|ecdsa|pkcs#?(?:1|5|7|8|11|12)|x\.?509|webauthn|passkeys?|argon2(?:i|d|id)?|pbkdf2|bcrypt|scrypt|hmac-?sha\d+|spdx|slsa|sarif|v\d+(?:\.\d+){1,2})$/i;
const KV_REQ_OR_TICKET_ID_RE =
  /^(?:[A-Z][A-Z0-9]{1,9}-\d{1,7}(?:\.\d{1,7}){0,4}(?:-[A-Z0-9]{1,12})?|(?:FDA-21CFR|ISO-13485|IEC-62304|ISO-26262)-[A-Z0-9]{1,16}(?:\.\d{1,7}){0,3}(?:-[A-Z0-9]{1,16})?)$/;
const EMAIL_RE =
  /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])/g;
const SAFE_EMAIL_DOMAIN_RE = /(?:@example\.(?:com|org|net)|@localhost|@users\.noreply\.github\.com|@test\.local)$/i;

function isSecretKvKeyName(rawKey) {
  const cleaned = toSafeString(rawKey).trim().replace(/^["']|["']$/g, '');
  if (!cleaned) return false;
  const spaced = cleaned
    .replace(/[_.-]+/g, ' ')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
  const rawSegs = spaced.toLowerCase().split(/\s+/).filter(Boolean);
  if (rawSegs.length === 0) return false;
  const segs = rawSegs.map((s) => s.replace(/\d+$/, '') || s);
  for (let i = 0; i < segs.length; i += 1) {
    if (KV_SECRET_EXACT_SEGMENTS.has(segs[i])) return true;
    if (i + 1 < segs.length && KV_SECRET_EXACT_SEGMENTS.has(segs[i] + segs[i + 1])) return true;
    if (i + 2 < segs.length && KV_SECRET_EXACT_SEGMENTS.has(segs[i] + segs[i + 1] + segs[i + 2])) return true;
  }
  return false;
}

function cmpCodeUnitsLocal(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Null-prototype and hostile-object safe string conversion (never throws TypeError).
 */
export function toSafeString(v) {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  return '';
}

export function stripInvisibleUnicode(raw) {
  const s = toSafeString(raw);
  if (!INVISIBLE_UNICODE_RE.test(s)) return s;
  return s.replace(INVISIBLE_UNICODE_GLOBAL_RE, '');
}

export function stripBidiControls(raw) {
  return toSafeString(raw).replace(BIDI_CONTROL_RE, '');
}

/**
 * Strips C0/DEL/C1 control characters and unpaired UTF-16 surrogates while preserving valid surrogate pairs.
 */
export function stripControlAndSurrogates(raw) {
  const s = toSafeString(raw);
  let out = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (
      (code >= 0x00 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f)
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          out += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) continue;
    out += s[i];
  }
  return out;
}

export function safePercentDecodeBounded(raw, maxPasses = 2) {
  let cur = toSafeString(raw);
  for (let pass = 0; pass < maxPasses; pass += 1) {
    if (!cur.includes('%')) break;
    const len = cur.length;
    let out = '';
    let i = 0;
    let changed = false;
    while (i < len) {
      if (cur.charCodeAt(i) === 37 && i + 2 < len) {
        const bytes = [];
        let j = i;
        while (j + 2 < len && cur.charCodeAt(j) === 37) {
          const hex = cur.slice(j + 1, j + 3);
          if (!/^[0-9A-Fa-f]{2}$/.test(hex)) break;
          bytes.push(parseInt(hex, 16));
          j += 3;
        }
        if (bytes.length > 0) {
          try {
            out += new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
            changed = true;
          } catch {
            out += cur.slice(i, j);
          }
          i = j;
          continue;
        }
      }
      out += cur[i];
      i += 1;
    }
    if (!changed) break;
    cur = out;
  }
  return cur;
}

export function safeUnicodeUnescape(raw) {
  const s = toSafeString(raw);
  if (!s.includes('\\u')) return s;
  return s.replace(/\\u([0-9A-Fa-f]{4})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

export function hasUtf16OrUtf32Bom(bytes) {
  if (bytes.byteLength >= 4) {
    if (bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0xfe && bytes[3] === 0xff) return true;
    if (bytes[0] === 0xff && bytes[1] === 0xfe && bytes[2] === 0x00 && bytes[3] === 0x00) return true;
  }
  if (bytes.byteLength >= 2) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return true;
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return true;
  }
  return false;
}

/**
 * Full-buffer binary, UTF-16/UTF-32 BOM, and fatal UTF-8 validity check.
 */
export function isBinaryOrNonUtf8Buffer(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes || []);
  if (bytes.includes(0)) return true;
  if (hasUtf16OrUtf32Bom(bytes)) return true;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return false;
  } catch {
    return true;
  }
}

/**
 * Iterative JSON nesting depth check (immune to JS call-stack overflow).
 */
export function measureJsonDepth(value, maxAllowed = MAX_JSON_DEPTH) {
  if (value === null || value === undefined || typeof value !== 'object') return 0;
  const stack = [{ node: value, depth: 1 }];
  let maxDepth = 1;
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) maxDepth = depth;
    if (depth > maxAllowed) return depth;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const child = node[i];
        if (child !== null && typeof child === 'object') {
          stack.push({ node: child, depth: depth + 1 });
        }
      }
    } else {
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i += 1) {
        const child = node[keys[i]];
        if (child !== null && typeof child === 'object') {
          stack.push({ node: child, depth: depth + 1 });
        }
      }
    }
  }
  return maxDepth;
}

function assertRawJsonDepthWithinLimit(raw, maxAllowed = MAX_JSON_DEPTH) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 92) {
        escaped = true;
      } else if (ch === 34) {
        inString = false;
      }
      continue;
    }
    if (ch === 34) {
      inString = true;
    } else if (ch === 123 || ch === 91) {
      depth += 1;
      if (depth > maxAllowed) {
        const err = new Error(`JSON nesting depth exceeds maximum ceiling (${maxAllowed}).`);
        err.code = 'ERR_JSON_DEPTH';
        throw err;
      }
    } else if (ch === 125 || ch === 93) {
      depth = Math.max(0, depth - 1);
    }
  }
}

/**
 * Prototype-pollution-safe JSON parser enforcing nesting depth <= 128 and null-prototype objects.
 */
export function safeJsonParse(rawText) {
  const raw = toSafeString(rawText);
  assertRawJsonDepthWithinLimit(raw, MAX_JSON_DEPTH);
  const parsed = JSON.parse(raw, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) return undefined;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const clean = Object.create(null);
      for (const k of Object.keys(value)) {
        if (!DANGEROUS_KEYS.has(k)) {
          clean[k] = value[k];
        }
      }
      return clean;
    }
    return value;
  });
  if (measureJsonDepth(parsed, MAX_JSON_DEPTH) > MAX_JSON_DEPTH) {
    const err = new Error(`JSON nesting depth exceeds maximum ceiling (${MAX_JSON_DEPTH}).`);
    err.code = 'ERR_JSON_DEPTH';
    throw err;
  }
  return parsed;
}

function recordSecret(state, raw, maxFindings) {
  if (typeof raw === 'string' && raw.length >= 4 && raw.length <= 4096 && state.rawSecrets.size < maxFindings) {
    state.rawSecrets.add(raw);
  }
}

function isPlaceholder(val) {
  const v = toSafeString(val).trim();
  if (!v) return true;
  if (/^\$\{\{[\s\S]*\}\}$/.test(v) || /^\{\{[^}]{1,80}\}\}$/.test(v) || /^\$\{[^}]{1,80}\}$/.test(v)) return true;
  if (/^<[^>]{1,80}>$/.test(v) || /^\[REDACTED(?::|_[A-Z0-9_]+)?[A-Z0-9_:]*\]$/i.test(v) || /^\*{3,}$/.test(v)) {
    return true;
  }
  // Never exempt values carrying real provider live-secret prefixes as placeholders.
  if (LIVE_PREFIX_RE.test(v)) return false;
  if (/^(?:YOUR_|REPLACE_WITH_|EXAMPLE|PLACEHOLDER|DUMMY|FAKE)/i.test(v)) return true;
  if (/^(?:NONE|NULL|TRUE|FALSE|UNDEFINED)$/i.test(v)) return true;
  return false;
}

export function isRealBasicCredential(tok, hasAuthHeader = false) {
  if (!tok || isPlaceholder(tok)) return false;
  if (hasAuthHeader) return true;
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(tok) && tok.length % 4 === 0 && tok.length <= 1024) {
    try {
      const decoded = Buffer.from(tok, 'base64').toString('utf8');
      if (decoded.includes(':') && /^[\x20-\x7E]{3,512}$/.test(decoded)) {
        return true;
      }
    } catch {
      // fall through
    }
  }
  if (/^[A-Za-z]+$/.test(tok)) return false;
  if (TECH_PROSE_TOKEN_RE.test(tok)) return false;
  if (!/[0-9+/=]/.test(tok) || !/[A-Za-z]/.test(tok)) return false;
  if (/[+/=]/.test(tok)) return tok.length >= 8;
  return tok.length >= 12;
}

function stripTrailingDots(input) {
  const s = toSafeString(input);
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 46) end -= 1;
  return { clean: s.slice(0, end), dots: s.slice(end) };
}

export function isRealBearerCredential(tok, hasAuthHeader = false) {
  const { clean } = stripTrailingDots(tok);
  if (!clean || clean.length < 8 || isPlaceholder(clean)) return false;
  if (hasAuthHeader) return true;
  if (TECH_PROSE_TOKEN_RE.test(clean)) return false;
  if (/^[A-Za-z]+$/.test(clean)) {
    const isSingleCaseOrTitle =
      clean === clean.toLowerCase() || clean === clean.toUpperCase() || /^[A-Z][a-z]+$/.test(clean);
    if (isSingleCaseOrTitle) return false;
    return clean.length >= 12;
  }
  if (/^[A-Za-z]+(?:-[A-Za-z]+)+$/.test(clean)) {
    const segs = clean.split('-');
    if (segs.every((seg) => /^[a-z]+$|^[A-Z]+$|^[A-Z][a-z]+$/.test(seg))) {
      return false;
    }
  }
  return /[0-9._~+/=-]/.test(clean);
}

function replaceBounded(text, re, state, maxFindings, category, placeholder, guardFn) {
  if (state.redactionCount >= maxFindings) return text;
  if (guardFn && !guardFn(text)) return text;
  re.lastIndex = 0;
  let out = '';
  let cursor = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (state.redactionCount >= maxFindings) break;
    if (!m[0]) {
      re.lastIndex += 1;
      continue;
    }
    if (isPlaceholder(m[0])) continue;
    out += text.slice(cursor, m.index) + placeholder;
    cursor = m.index + m[0].length;
    state.redactionCount += 1;
    state.categories.add(category);
    recordSecret(state, m[0], maxFindings);
  }
  if (cursor === 0) return text;
  return out + text.slice(cursor);
}

function redactPemBlocks(text, state, maxFindings) {
  if (state.redactionCount >= maxFindings) return text;
  let out = text;
  if (out.includes('-----')) {
    PEM_BEGIN_RE.lastIndex = 0;
    PEM_END_RE.lastIndex = 0;
    let nextEnd = PEM_END_RE.exec(out);
    let cursor = 0;
    let rebuilt = '';
    let m;
    while ((m = PEM_BEGIN_RE.exec(out)) !== null) {
      if (state.redactionCount >= maxFindings) break;
      if (m.index < cursor) continue;
      rebuilt += out.slice(cursor, m.index);
      const beginEnd = m.index + m[0].length;
      while (nextEnd !== null && nextEnd.index < beginEnd) {
        nextEnd = PEM_END_RE.exec(out);
      }
      const blockEnd = nextEnd !== null ? nextEnd.index + nextEnd[0].length : out.length;
      const rawBlock = out.slice(m.index, blockEnd);
      state.redactionCount += 1;
      state.categories.add('private_key_pem');
      recordSecret(state, m[0], maxFindings);
      recordSecret(state, rawBlock, maxFindings);
      rebuilt += '[REDACTED_PRIVATE_KEY]';
      cursor = blockEnd;
      if (nextEnd === null) break;
      PEM_BEGIN_RE.lastIndex = cursor;
    }
    if (cursor > 0) {
      out = rebuilt + out.slice(cursor);
    }
    out = replaceBounded(out, PEM_END_RE, state, maxFindings, 'private_key_pem', '[REDACTED_PRIVATE_KEY]', (t) => t.includes('-----'));
  }
  out = replaceBounded(
    out,
    PROC_ENCRYPTED_RE,
    state,
    maxFindings,
    'private_key_pem',
    '[REDACTED_PRIVATE_KEY]',
    (t) => t.includes(':') && /proc-type/i.test(t)
  );
  return out;
}

/**
 * Pure linear O(n) URL userinfo (using lastIndexOf('@') in authority) and sensitive query secret redactor.
 */
function redactUrlsLinear(text, state, maxFindings) {
  if (state.redactionCount >= maxFindings || !text.includes('://')) return text;
  const len = text.length;
  let pos = 0;
  let out = '';
  let lastWritten = 0;

  while (pos < len && state.redactionCount < maxFindings) {
    const sep = text.indexOf('://', pos);
    if (sep === -1) break;

    let schemeStart = sep;
    while (schemeStart > 0 && sep - schemeStart < 16) {
      const ch = text[schemeStart - 1];
      if (!/[A-Za-z0-9+.-]/.test(ch)) break;
      schemeStart -= 1;
    }
    const scheme = text.slice(schemeStart, sep).toLowerCase();
    const afterScheme = sep + 3;
    if (!URL_SCHEMES.has(scheme)) {
      pos = afterScheme;
      continue;
    }

    let end = afterScheme;
    let authorityEnd = -1;
    while (end < len && !URL_STOP_CHARS.has(text[end])) {
      const ch = text[end];
      if (authorityEnd === -1 && (ch === '/' || ch === '?' || ch === '#')) {
        authorityEnd = end;
      }
      end += 1;
    }
    if (authorityEnd === -1) authorityEnd = end;
    pos = end;

    const spans = [];
    const authority = text.slice(afterScheme, authorityEnd);
    const relAt = authority.lastIndexOf('@');
    if (relAt > 0) {
      const relColon = authority.indexOf(':');
      if (relColon >= 0 && relColon < relAt) {
        const passStart = afterScheme + relColon + 1;
        const passEnd = afterScheme + relAt;
        const passVal = text.slice(passStart, passEnd);
        if (passVal.length >= 3 && !isPlaceholder(passVal)) {
          spans.push({ start: passStart, end: passEnd, token: '[REDACTED_SECRET]', cat: 'url_userinfo', raw: passVal });
        }
      }
    }

    const qIdx = text.indexOf('?', afterScheme);
    if (qIdx !== -1 && qIdx < end) {
      const hashIdx = text.indexOf('#', qIdx);
      const qEnd = hashIdx !== -1 && hashIdx < end ? hashIdx : end;
      let cur = qIdx + 1;
      while (cur < qEnd && state.redactionCount + spans.length < maxFindings) {
        const amp = text.indexOf('&', cur);
        const segEnd = amp !== -1 && amp < qEnd ? amp : qEnd;
        const eq = text.indexOf('=', cur);
        if (eq > cur && eq < segEnd) {
          const kName = stripInvisibleUnicode(text.slice(cur, eq)).trim().toLowerCase();
          const vStart = eq + 1;
          const vVal = text.slice(vStart, segEnd);
          if (SENSITIVE_QUERY_KEYS.has(kName) && vVal.length >= 6 && !isPlaceholder(vVal)) {
            spans.push({ start: vStart, end: segEnd, token: '[REDACTED_SECRET]', cat: 'url_query_secret', raw: vVal });
          }
        }
        cur = segEnd + 1;
      }
    }

    for (const sp of spans) {
      if (state.redactionCount >= maxFindings) break;
      out += text.slice(lastWritten, sp.start) + sp.token;
      lastWritten = sp.end;
      state.redactionCount += 1;
      state.categories.add(sp.cat);
      recordSecret(state, sp.raw, maxFindings);
    }
  }

  if (lastWritten === 0) return text;
  return out + text.slice(lastWritten);
}

/**
 * Pure linear O(n) order-independent Azure SAS signature redactor for bare and header-style SAS strings.
 */
function redactAzureSasLinear(text, state, maxFindings) {
  if (state.redactionCount >= maxFindings || !text.includes('=') || !/sig=/i.test(text)) {
    return text;
  }
  const len = text.length;
  let i = 0;
  let out = '';
  let lastWritten = 0;

  while (i < len && state.redactionCount < maxFindings) {
    while (i < len && SAS_STOP_CHARS.has(text[i])) i += 1;
    const runStart = i;
    while (i < len && !SAS_STOP_CHARS.has(text[i])) i += 1;
    const runEnd = i;
    if (runEnd - runStart < 10) continue;
    const ampIdx = text.indexOf('&', runStart);
    if (ampIdx === -1 || ampIdx >= runEnd) continue;

    let hasCompanion = false;
    const sigSpans = [];
    let cur = runStart;
    while (cur < runEnd) {
      const nextAmp = text.indexOf('&', cur);
      const segEnd = nextAmp !== -1 && nextAmp < runEnd ? nextAmp : runEnd;
      const eq = text.indexOf('=', cur);
      if (eq > cur && eq < segEnd) {
        const key = stripInvisibleUnicode(text.slice(cur, eq)).trim().toLowerCase();
        if (AZURE_SAS_COMPANION_KEYS.has(key)) {
          hasCompanion = true;
        } else if (key === 'sig') {
          const valStart = eq + 1;
          const val = text.slice(valStart, segEnd);
          if (val.length >= 6 && !isPlaceholder(val)) {
            sigSpans.push({ start: valStart, end: segEnd, raw: val });
          }
        }
      }
      cur = segEnd + 1;
    }

    if (hasCompanion && sigSpans.length > 0) {
      for (const sp of sigSpans) {
        if (state.redactionCount >= maxFindings) break;
        out += text.slice(lastWritten, sp.start) + '[REDACTED_SECRET]';
        lastWritten = sp.end;
        state.redactionCount += 1;
        state.categories.add('azure_sas');
        recordSecret(state, sp.raw, maxFindings);
      }
    }
  }

  if (lastWritten === 0) return text;
  return out + text.slice(lastWritten);
}

function scrubReleaseCore(inputText, state, maxFindings, scrubEmails = true) {
  let text = redactPemBlocks(inputText, state, maxFindings);

  text = replaceBounded(text, PUTTY_KEY_RE, state, maxFindings, 'putty_private_key', '[REDACTED_PRIVATE_KEY]', (t) => /putty/i.test(t));
  text = replaceBounded(text, AWS_KEY_RE, state, maxFindings, 'aws_access_key', '[REDACTED_AWS_KEY]', (t) => t.includes(AWS_KEY_PREFIX_A) || t.includes(AWS_KEY_PREFIX_B));
  text = replaceBounded(text, GITHUB_TOK_RE, state, maxFindings, 'github_token', '[REDACTED_GITHUB_TOKEN]', (t) => t.includes('_'));
  text = replaceBounded(text, ATLASSIAN_TOK_RE, state, maxFindings, 'atlassian_token', '[REDACTED_ATLASSIAN_TOKEN]', (t) => t.includes(ATL_PREFIX));
  text = replaceBounded(text, STRIPE_KEY_RE, state, maxFindings, 'stripe_key', '[REDACTED_STRIPE_KEY]', (t) => t.includes('_live_'));
  text = replaceBounded(text, SLACK_TOK_RE, state, maxFindings, 'slack_token', '[REDACTED_SLACK_TOKEN]', (t) => t.includes(SLACK_PREFIX));
  text = replaceBounded(text, JWT_RE, state, maxFindings, 'jwt_token', '[REDACTED_JWT]', (t) => t.includes('eyJ'));

  // HTTP Basic (0 English prose FP, preserves trailing '.')
  if (state.redactionCount < maxFindings && (text.includes('B') || text.includes('b'))) {
    BASIC_AUTH_RE.lastIndex = 0;
    let out = '';
    let cursor = 0;
    let m;
    while ((m = BASIC_AUTH_RE.exec(text)) !== null) {
      if (state.redactionCount >= maxFindings) break;
      const prefix = m[1];
      const { clean: tok, dots: trailingDots } = stripTrailingDots(m[2]);
      const hasAuthHeader = /^authorization/i.test(prefix);
      if (!isRealBasicCredential(tok, hasAuthHeader)) continue;
      out += text.slice(cursor, m.index) + `${prefix} [REDACTED_SECRET]${trailingDots}`;
      cursor = m.index + m[0].length;
      state.redactionCount += 1;
      state.categories.add('basic_auth');
      recordSecret(state, tok, maxFindings);
    }
    if (cursor > 0) text = out + text.slice(cursor);
  }

  // HTTP Bearer (0 English prose FP, preserves trailing '.')
  if (state.redactionCount < maxFindings && (text.includes('B') || text.includes('b'))) {
    BEARER_AUTH_RE.lastIndex = 0;
    let out = '';
    let cursor = 0;
    let m;
    while ((m = BEARER_AUTH_RE.exec(text)) !== null) {
      if (state.redactionCount >= maxFindings) break;
      const prefix = m[1];
      const { clean: cleanTok, dots: trailingDots } = stripTrailingDots(m[2]);
      const hasAuthHeader = /^authorization/i.test(prefix);
      if (!isRealBearerCredential(cleanTok, hasAuthHeader)) continue;
      out += text.slice(cursor, m.index) + `${prefix} [REDACTED_SECRET]${trailingDots}`;
      cursor = m.index + m[0].length;
      state.redactionCount += 1;
      state.categories.add('bearer_token');
      recordSecret(state, cleanTok, maxFindings);
    }
    if (cursor > 0) text = out + text.slice(cursor);
  }

  // Linear O(n) URL credentials and order-independent Azure SAS
  text = redactUrlsLinear(text, state, maxFindings);
  text = redactAzureSasLinear(text, state, maxFindings);

  // Pure linear O(n) JSON-quoted, single-quoted, unclosed-quoted, and inline KV secrets
  if (state.redactionCount < maxFindings && (text.includes('=') || text.includes(':')) && KV_FAST_KEYWORD_RE.test(text)) {
    const len = text.length;
    let out = '';
    let cursor = 0;
    KV_KEY_HEAD_RE.lastIndex = 0;
    let m;
    while ((m = KV_KEY_HEAD_RE.exec(text)) !== null) {
      if (state.redactionCount >= maxFindings) break;
      if (m.index < cursor) {
        KV_KEY_HEAD_RE.lastIndex = cursor;
        continue;
      }
      const head = m[0];
      const sepIdx = head.search(/[:=]/);
      const rawKey = sepIdx > 0 ? head.slice(0, sepIdx) : head;
      if (!isSecretKvKeyName(rawKey)) {
        continue;
      }
      const valStart = m.index + head.length;
      if (valStart >= len) break;
      const first = text[valStart];
      if (first === '"' || first === "'") {
        const q = first;
        let i = valStart + 1;
        let closed = false;
        while (i < len) {
          const ch = text[i];
          if (ch === '\\') {
            i = Math.min(len, i + 2);
            continue;
          }
          if (ch === q) {
            closed = true;
            break;
          }
          if (ch === '\r' || ch === '\n') break;
          i += 1;
        }
        const rawVal = text.slice(valStart + 1, i);
        if (rawVal.length >= 6 && !isPlaceholder(rawVal) && !/^https?:\/\//i.test(rawVal)) {
          out += text.slice(cursor, valStart + 1) + '[REDACTED_SECRET]';
          cursor = i;
          state.redactionCount += 1;
          state.categories.add('kv_secret');
          recordSecret(state, rawVal, maxFindings);
        }
        KV_KEY_HEAD_RE.lastIndex = closed ? i + 1 : i;
        continue;
      }
      let end = valStart;
      while (end < len && !KV_UNQUOTED_STOP.has(text[end])) {
        end += 1;
      }
      const rawVal = text.slice(valStart, end);
      if (rawVal.length >= 6 && !isPlaceholder(rawVal) && !/^https?:\/\//i.test(rawVal)) {
        const isColonSep = head.includes(':') && !head.includes('=');
        let skipNaturalProse = false;
        if (isColonSep && !LIVE_PREFIX_RE.test(rawVal)) {
          const strippedVal = stripTrailingDots(rawVal).clean;
          if (
            KV_REQ_OR_TICKET_ID_RE.test(strippedVal) ||
            TECH_PROSE_TOKEN_RE.test(strippedVal) ||
            KV_COLON_PROSE_DESCRIPTORS.has(strippedVal.toLowerCase())
          ) {
            skipNaturalProse = true;
          } else if (/^(?:[a-z]+|[A-Z][a-z]+|[A-Z]+)$/.test(strippedVal)) {
            const after = text.slice(end, end + 12);
            if (/^[ \t]+[A-Za-z0-9(]/.test(after)) skipNaturalProse = true;
          }
        }
        if (!skipNaturalProse) {
          out += text.slice(cursor, valStart) + '[REDACTED_SECRET]';
          cursor = end;
          state.redactionCount += 1;
          state.categories.add('kv_secret');
          recordSecret(state, rawVal, maxFindings);
        }
      }
      KV_KEY_HEAD_RE.lastIndex = end;
    }
    if (cursor > 0) text = out + text.slice(cursor);
  }

  // Non-example email PII scrubbing (tracks emailRedactionCount separately from secret redactions)
  if (scrubEmails && state.redactionCount < maxFindings && text.includes('@')) {
    EMAIL_RE.lastIndex = 0;
    let out = '';
    let cursor = 0;
    let m;
    while ((m = EMAIL_RE.exec(text)) !== null) {
      if (state.redactionCount >= maxFindings) break;
      const addr = m[1];
      if (SAFE_EMAIL_DOMAIN_RE.test(addr)) continue;
      if (m.index >= 3 && text.slice(m.index - 3, m.index) === '://') continue;
      out += text.slice(cursor, m.index) + '[REDACTED_EMAIL]';
      cursor = m.index + addr.length;
      state.redactionCount += 1;
      state.emailRedactionCount += 1;
      state.categories.add('email_pii');
      recordSecret(state, addr, maxFindings);
    }
    if (cursor > 0) text = out + text.slice(cursor);
  }

  return text;
}

/**
 * Strictly linear O(n) zero-echo secret and email PII redactor for traceability metadata.
 * Detects invisible-Unicode, bounded 2-pass percent-encoding, and JSON unicode-escape bypasses,
 * and early-breaks at maxFindings with a fail-closed truncation marker.
 * Returns { redactedText, redactionCount, secretRedactionCount, emailRedactionCount, categories, rawSecrets, capped }.
 */
export function redactReleaseText(input, options = {}) {
  const original = toSafeString(input);
  if (!original) {
    return {
      redactedText: '',
      redactionCount: 0,
      secretRedactionCount: 0,
      emailRedactionCount: 0,
      categories: [],
      rawSecrets: new Set(),
      capped: false,
    };
  }
  const maxFindings =
    Number.isInteger(options?.maxFindings) && options.maxFindings > 0
      ? options.maxFindings
      : MAX_FINDINGS_PER_FILE;
  const scrubEmails = options?.scrubEmails !== false;

  const state = {
    redactionCount: 0,
    emailRedactionCount: 0,
    categories: new Set(),
    rawSecrets: new Set(),
  };

  let text = scrubReleaseCore(original, state, maxFindings, scrubEmails);

  const probeNormalized = (candidate) => {
    if (state.redactionCount >= maxFindings || candidate === text) return;
    const probeState = { redactionCount: 0, emailRedactionCount: 0, categories: new Set(), rawSecrets: new Set() };
    const probeText = scrubReleaseCore(candidate, probeState, maxFindings - state.redactionCount, scrubEmails);
    if (probeState.redactionCount > 0) {
      text = probeText;
      state.redactionCount += probeState.redactionCount;
      state.emailRedactionCount += probeState.emailRedactionCount;
      for (const cat of probeState.categories) state.categories.add(cat);
      for (const s of probeState.rawSecrets) recordSecret(state, s, maxFindings);
    }
  };

  if (state.redactionCount < maxFindings && INVISIBLE_UNICODE_RE.test(text)) {
    probeNormalized(stripInvisibleUnicode(text));
  }
  if (state.redactionCount < maxFindings && text.includes('%')) {
    const decoded = safePercentDecodeBounded(text, 2);
    const cleaned = INVISIBLE_UNICODE_RE.test(decoded) ? stripInvisibleUnicode(decoded) : decoded;
    probeNormalized(cleaned);
    if (state.redactionCount < maxFindings && cleaned.includes('\\u')) {
      const unescaped = safeUnicodeUnescape(cleaned);
      probeNormalized(INVISIBLE_UNICODE_RE.test(unescaped) ? stripInvisibleUnicode(unescaped) : unescaped);
    }
  }
  if (state.redactionCount < maxFindings && text.includes('\\u')) {
    const unescaped = safeUnicodeUnescape(text);
    const cleaned = INVISIBLE_UNICODE_RE.test(unescaped) ? stripInvisibleUnicode(unescaped) : unescaped;
    probeNormalized(cleaned);
    if (state.redactionCount < maxFindings && cleaned.includes('%')) {
      const decoded = safePercentDecodeBounded(cleaned, 2);
      probeNormalized(INVISIBLE_UNICODE_RE.test(decoded) ? stripInvisibleUnicode(decoded) : decoded);
    }
  }

  const capped = state.redactionCount >= maxFindings;
  const secretRedactionCount = Math.max(0, state.redactionCount - state.emailRedactionCount);
  return {
    redactedText: capped ? '[TRUNCATED:REDACTION_CAP_REACHED]' : text,
    redactionCount: state.redactionCount,
    secretRedactionCount,
    emailRedactionCount: state.emailRedactionCount,
    categories: [...state.categories].sort(cmpCodeUnitsLocal),
    rawSecrets: state.rawSecrets,
    capped,
  };
}

const STRICT_ISO_TS_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

/**
 * Parses an ISO 8601 timestamp strictly with explicit timezone and calendar-rollover rejection.
 * Supports 1..9 fractional second digits and returns finite epoch milliseconds, or NaN for invalid timestamps.
 */
export function parseStrictIsoTimestampMs(raw) {
  if (typeof raw !== 'string') return Number.NaN;
  const trimmed = raw.trim();
  const m = STRICT_ISO_TS_RE.exec(trimmed);
  if (!m) return Number.NaN;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const millis = m[7] === undefined ? 0 : Number(m[7].slice(0, 3).padEnd(3, '0'));
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return Number.NaN;
  }
  const baseMs = Date.UTC(year, month - 1, day, hour, minute, second, millis);
  const cal = new Date(baseMs);
  if (
    cal.getUTCFullYear() !== year ||
    cal.getUTCMonth() !== month - 1 ||
    cal.getUTCDate() !== day
  ) {
    return Number.NaN;
  }
  if (m[8] === 'Z') return baseMs;
  const tzHour = Number(m[10]);
  const tzMin = Number(m[11]);
  if (tzHour > 23 || tzMin > 59) return Number.NaN;
  const offsetMs = (tzHour * 60 + tzMin) * 60 * 1000;
  return m[9] === '+' ? baseMs - offsetMs : baseMs + offsetMs;
}
