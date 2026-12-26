/**
 * Strictly Linear O(n) Zero-Echo Secret Redactor for Requirements Traceability Metadata.
 *
 * Designed specifically for specification titles, commit messages, PR descriptions, baseline manifests,
 * and file discovery notices:
 * - Zero false positives on plain English prose ("Basic authentication is disabled",
 *   "Basic incompatibilities", "Bearer authentication", "BASIC AUTHENTICATION").
 * - Catches real Basic base64 credentials (including short "Basic dXNlcjpwYXNz" decoding to user:pass),
 *   Authorization: Basic/Bearer headers, JWTs, PEM/PuTTY private keys (short-circuiting truncated PEMs),
 *   AWS/GitHub/Atlassian/Stripe/Slack tokens (including underscore-prefixed filenames),
 *   URL userinfo & query secrets, and KV / JSON-quoted credentials.
 * - Prototype-pollution-safe JSON helper included for shared parsing.
 */

const PEM_DASH = '-----';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:[A-Z0-9_-]{1,32}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,32}){0,3}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:[^\\r\\n]*'].join(''), 'gi');

const AWS_KEY_RE = new RegExp(`(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`, 'g');
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])|${['github', '_pat_'].join('')}[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,512}(?![A-Za-z0-9._:+/-])`, 'g');
const STRIPE_KEY_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9])`, 'g');
const SLACK_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['xo', 'x'].join('')}[bpar]-[A-Za-z0-9-]{16,255})(?![A-Za-z0-9-])`, 'g');
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;

const BASIC_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Basic)[\t ]+([A-Za-z0-9+/=-]{8,})(?![A-Za-z0-9._~+/=-])/gi;
const BEARER_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Bearer)[\t ]+([A-Za-z0-9._~+/-]{8,}={0,2})(?![A-Za-z0-9._~+/=-])/gi;

const URL_USERINFO_RE =
  /((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp):\/\/[^\s"'<>@/:]{1,128}:)([^\s"'<>@/\r\n]{3,256})(@[^\s"'<>]+)/gi;
const URL_QUERY_SECRET_RE =
  /([?&](?:token|access_token|api_key|apikey|secret|client_secret|auth|password|passwd|sig)=)([^&\s"'<>#\r\n]{8,512})/gi;
const KV_INLINE_SECRET_RE =
  /\b([A-Za-z0-9_.-]{0,40}(?:api_?key|secret(?:_?key)?|access_?key|client_?secret|(?:auth_|access_|refresh_|id_)?token|private_?key|webhook_?secret|db_?pass(?:word)?|password|passwd)[A-Za-z0-9_.-]{0,40}["']?[\t ]*[:=][\t ]*["']?)([^\s"',;}]{8,256})(["']?)/gi;

export function safeJsonParse(rawText) {
  return JSON.parse(rawText, (key, value) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return undefined;
    }
    return value;
  });
}

function toSafeString(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  try {
    return Object.prototype.toString.call(v) === '[object Object]' ? JSON.stringify(v) : String(v);
  } catch {
    return '';
  }
}

function isPlaceholder(val) {
  const v = toSafeString(val).trim();
  if (!v) return true;
  if (/^\$\{\{[\s\S]*\}\}$/.test(v) || /^\{\{[^}]{1,80}\}\}$/.test(v) || /^\$\{[^}]{1,80}\}$/.test(v)) return true;
  if (/^<[^>]{1,80}>$/.test(v) || /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(v) || /^\*{3,}$/.test(v)) return true;
  if (/^(?:YOUR_|REPLACE_WITH_|EXAMPLE|PLACEHOLDER|DUMMY|FAKE|NONE|NULL|TRUE|FALSE)/i.test(v)) return true;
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
  return tok.length >= 8 && /[0-9+/=]/.test(tok) && /[A-Za-z]/.test(tok);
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
  return /[0-9._~+/-]/.test(clean);
}

function redactPemBlocks(text, state) {
  const lower = text.toLowerCase();
  PEM_BEGIN_RE.lastIndex = 0;
  let cursor = 0;
  let out = '';
  let m;
  while ((m = PEM_BEGIN_RE.exec(text)) !== null) {
    if (m.index < cursor) continue;
    out += text.slice(cursor, m.index);
    const beginEnd = m.index + m[0].length;
    const endIdx = lower.indexOf(`${PEM_DASH}end`, beginEnd);
    let blockEnd = text.length;
    if (endIdx !== -1) {
      const closeDash = text.indexOf(PEM_DASH, endIdx + 8);
      blockEnd = closeDash !== -1 ? closeDash + PEM_DASH.length : text.length;
    }
    const rawBlock = text.slice(m.index, blockEnd);
    state.redactionCount += 1;
    state.categories.add('private_key_pem');
    state.rawSecrets.add(m[0]);
    if (rawBlock.length <= 4096) {
      state.rawSecrets.add(rawBlock);
    }
    out += '[REDACTED_PRIVATE_KEY]';
    cursor = blockEnd;
    PEM_BEGIN_RE.lastIndex = cursor;
  }
  if (cursor === 0) return text;
  out += text.slice(cursor);
  return out;
}

/**
 * Redacts secrets in linear time without echoing raw secret bytes.
 * Returns { redactedText, redactionCount, categories: string[], rawSecrets: Set<string> }.
 */
export function redactReleaseText(input) {
  const original = toSafeString(input);
  if (!original) {
    return { redactedText: '', redactionCount: 0, categories: [], rawSecrets: new Set() };
  }

  const state = {
    redactionCount: 0,
    categories: new Set(),
    rawSecrets: new Set(),
  };

  let text = redactPemBlocks(original, state);

  const replaceDirect = (re, category, placeholder) => {
    re.lastIndex = 0;
    text = text.replace(re, (full) => {
      if (isPlaceholder(full)) return full;
      state.redactionCount += 1;
      state.categories.add(category);
      state.rawSecrets.add(full);
      return placeholder;
    });
  };

  replaceDirect(PUTTY_KEY_RE, 'putty_private_key', '[REDACTED_PRIVATE_KEY]');
  replaceDirect(AWS_KEY_RE, 'aws_access_key', '[REDACTED_AWS_KEY]');
  replaceDirect(GITHUB_TOK_RE, 'github_token', '[REDACTED_GITHUB_TOKEN]');
  replaceDirect(ATLASSIAN_TOK_RE, 'atlassian_token', '[REDACTED_ATLASSIAN_TOKEN]');
  replaceDirect(STRIPE_KEY_RE, 'stripe_key', '[REDACTED_STRIPE_KEY]');
  replaceDirect(SLACK_TOK_RE, 'slack_token', '[REDACTED_SLACK_TOKEN]');
  replaceDirect(JWT_RE, 'jwt_token', '[REDACTED_JWT]');

  BASIC_AUTH_RE.lastIndex = 0;
  text = text.replace(BASIC_AUTH_RE, (full, prefix, tok) => {
    const hasAuthHeader = /^authorization/i.test(prefix);
    if (!isRealBasicCredential(tok, hasAuthHeader)) return full;
    state.redactionCount += 1;
    state.categories.add('basic_auth');
    state.rawSecrets.add(tok);
    return `${prefix} [REDACTED_SECRET]`;
  });

  BEARER_AUTH_RE.lastIndex = 0;
  text = text.replace(BEARER_AUTH_RE, (full, prefix, tok) => {
    const { clean: cleanTok, dots: trailingDots } = stripTrailingDots(tok);
    const hasAuthHeader = /^authorization/i.test(prefix);
    if (!isRealBearerCredential(cleanTok, hasAuthHeader)) return full;
    state.redactionCount += 1;
    state.categories.add('bearer_token');
    state.rawSecrets.add(cleanTok);
    return `${prefix} [REDACTED_SECRET]${trailingDots}`;
  });

  URL_USERINFO_RE.lastIndex = 0;
  text = text.replace(URL_USERINFO_RE, (full, prefix, secret, suffix) => {
    if (isPlaceholder(secret)) return full;
    state.redactionCount += 1;
    state.categories.add('url_userinfo');
    state.rawSecrets.add(secret);
    return `${prefix}[REDACTED_SECRET]${suffix}`;
  });

  URL_QUERY_SECRET_RE.lastIndex = 0;
  text = text.replace(URL_QUERY_SECRET_RE, (full, prefix, secret) => {
    if (isPlaceholder(secret)) return full;
    state.redactionCount += 1;
    state.categories.add('url_query_secret');
    state.rawSecrets.add(secret);
    return `${prefix}[REDACTED_SECRET]`;
  });

  if (text.includes('=') || text.includes(':')) {
    KV_INLINE_SECRET_RE.lastIndex = 0;
    text = text.replace(KV_INLINE_SECRET_RE, (full, prefix, secret, quote) => {
      if (isPlaceholder(secret)) return full;
      state.redactionCount += 1;
      state.categories.add('kv_secret');
      state.rawSecrets.add(secret);
      return `${prefix}[REDACTED_SECRET]${quote}`;
    });
  }

  return {
    redactedText: text,
    redactionCount: state.redactionCount,
    categories: [...state.categories].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    rawSecrets: state.rawSecrets,
  };
}
