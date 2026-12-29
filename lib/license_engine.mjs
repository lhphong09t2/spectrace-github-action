/**
 * Deterministic Offline Ed25519 License Engine for RevClamp SpecTrace CI Gate.
 *
 * Security Invariants:
 * - Zero outbound network calls (100% offline verification via node:crypto).
 * - Pinned 44-byte Ed25519 SPKI DER public key verified at module load time (zero env pubkey override).
 * - Enforces Ed25519-only key type and exact 64-byte signature length before crypto.verify(null, ...).
 * - Refuses non-air-gapped plans (such as starter) and out-of-range/non-integer graceDays (0..30) fail-closed.
 */
import crypto from 'node:crypto';
import { readBoundedRegularBytes } from './rtm_scanner.mjs';
import { parseStrictIsoTimestampMs, safeJsonParse, toSafeString } from './secret_redactor.mjs';

export const MS_PER_DAY = 86400000;
export const LICENSE_SCHEMA_VERSION = 1;
export const DEFAULT_GRACE_DAYS = 14;
export const MAX_CLOCK_SKEW_MS = 300000;
export const ED25519_SIG_BYTES = 64;

export const VALID_PLANS = Object.freeze({
  team: { name: 'Team', priceLabel: 'Offline Team', maxFiles: 2500, airGapped: true },
  enterprise: { name: 'Enterprise', priceLabel: 'Offline Enterprise', maxFiles: 5000, airGapped: true },
});

// Pinned 44-byte Ed25519 SPKI DER public key for production license verification (zero secret material).
export const DEFAULT_PUBLIC_KEY_SPKI_B64 = 'MCowBQYDK2VwAyEAQen/EFZ4Vye7+jivY+sy2C4wlZmAejhQnwpbTmMLcNo=';

const PINNED_DEFAULT_PUBKEY = crypto.createPublicKey({
  key: Buffer.from(DEFAULT_PUBLIC_KEY_SPKI_B64, 'base64'),
  format: 'der',
  type: 'spki',
});
if (PINNED_DEFAULT_PUBKEY.asymmetricKeyType !== 'ed25519') {
  throw new Error('Pinned DEFAULT_PUBLIC_KEY_SPKI_B64 is not a valid Ed25519 public key');
}

export function toBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function fromBase64Url(str) {
  const clean = String(str ?? '').trim();
  if (!clean || !/^[A-Za-z0-9_-]+$/.test(clean)) {
    throw new Error('Malformed base64url signature');
  }
  const padded = clean.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (clean.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

export function canonicalLicensePayload(claims) {
  const normalized = {
    expiresAt: String(claims.expiresAt ?? ''),
    graceDays: Number(claims.graceDays ?? DEFAULT_GRACE_DAYS),
    issuedAt: String(claims.issuedAt ?? ''),
    keyId: String(claims.keyId ?? ''),
    licenseId: String(claims.licenseId ?? ''),
    org: String(claims.org ?? ''),
    plan: String(claims.plan ?? ''),
    seats: Number(claims.seats ?? 0),
    version: Number(claims.version ?? LICENSE_SCHEMA_VERSION),
  };
  return new TextEncoder().encode(JSON.stringify(normalized));
}

export function normalizePublicKeyObject(publicKeyInput) {
  if (!publicKeyInput) {
    throw new Error('Missing Ed25519 public verification key');
  }
  let keyObj;
  if (publicKeyInput instanceof crypto.KeyObject) {
    keyObj = publicKeyInput;
  } else if (typeof publicKeyInput === 'string') {
    const trimmed = publicKeyInput.trim();
    if (trimmed === DEFAULT_PUBLIC_KEY_SPKI_B64) {
      keyObj = PINNED_DEFAULT_PUBKEY;
    } else if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      keyObj = crypto.createPublicKey(trimmed);
    } else {
      const spkiDer = Buffer.from(trimmed, 'base64');
      keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    }
  } else if (Buffer.isBuffer(publicKeyInput) || publicKeyInput instanceof Uint8Array) {
    const buf = Buffer.from(publicKeyInput);
    const maybePem = buf.toString('utf8').trim();
    keyObj = maybePem.startsWith('-----BEGIN PUBLIC KEY-----')
      ? crypto.createPublicKey(buf)
      : crypto.createPublicKey({ key: buf, format: 'der', type: 'spki' });
  } else if (typeof publicKeyInput === 'object' && publicKeyInput.kty === 'OKP') {
    keyObj = crypto.createPublicKey({ key: publicKeyInput, format: 'jwk' });
  } else {
    throw new Error('Unsupported public key format');
  }
  if (!keyObj || keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Public verification key must be an Ed25519 public key (got ${keyObj?.type || 'unknown'}/${keyObj?.asymmetricKeyType || 'unknown'})`
    );
  }
  return keyObj;
}

export function normalizePrivateKeyObject(privateKeyInput) {
  if (!privateKeyInput) {
    throw new Error('Missing Ed25519 private signing key');
  }
  let keyObj;
  if (privateKeyInput instanceof crypto.KeyObject) {
    keyObj = privateKeyInput;
  } else if (
    typeof privateKeyInput === 'object' &&
    !Buffer.isBuffer(privateKeyInput) &&
    !(privateKeyInput instanceof Uint8Array) &&
    privateKeyInput.kty === 'OKP'
  ) {
    keyObj = crypto.createPrivateKey({ key: privateKeyInput, format: 'jwk' });
  } else {
    keyObj = crypto.createPrivateKey(privateKeyInput);
  }
  if (!keyObj || keyObj.type !== 'private' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Private signing key must be an Ed25519 private key (got ${keyObj?.type || 'unknown'}/${keyObj?.asymmetricKeyType || 'unknown'})`
    );
  }
  return keyObj;
}

export function signOfflineLicense(claims, privateKeyInput) {
  const keyObj = normalizePrivateKeyObject(privateKeyInput);
  const graceDays = claims.graceDays === undefined ? DEFAULT_GRACE_DAYS : claims.graceDays;
  if (!Number.isInteger(graceDays) || graceDays < 0 || graceDays > 30) {
    throw new Error('graceDays must be an integer between 0 and 30');
  }
  const normalized = {
    version: Number(claims.version ?? LICENSE_SCHEMA_VERSION),
    licenseId: String(claims.licenseId),
    plan: String(claims.plan),
    org: String(claims.org),
    seats: Number(claims.seats),
    issuedAt: String(claims.issuedAt),
    expiresAt: String(claims.expiresAt),
    graceDays,
    keyId: String(claims.keyId),
  };
  const sig = crypto.sign(null, canonicalLicensePayload(normalized), keyObj);
  return {
    ...normalized,
    signature: toBase64Url(sig),
  };
}

export function verifyOfflineLicense(licenseInput, options = {}) {
  const nowDate = options.nowDate instanceof Date ? options.nowDate : new Date();
  const nowMs = nowDate.getTime();
  if (!Number.isFinite(nowMs)) {
    return { valid: false, status: 'INVALID_CLOCK', error: 'Invalid system clock timestamp.' };
  }
  const pubKeySource = options.publicKey || DEFAULT_PUBLIC_KEY_SPKI_B64;

  let doc;
  try {
    doc = typeof licenseInput === 'string' ? safeJsonParse(licenseInput) : licenseInput;
  } catch {
    return { valid: false, status: 'MALFORMED_JSON', error: 'License file is not valid JSON.' };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { valid: false, status: 'MALFORMED_LICENSE', error: 'License payload must be a JSON object.' };
  }
  if (doc.version !== LICENSE_SCHEMA_VERSION) {
    return { valid: false, status: 'UNSUPPORTED_VERSION', error: `Unsupported license schema version: ${toSafeString(doc.version)}` };
  }
  if (!Object.hasOwn(VALID_PLANS, toSafeString(doc.plan))) {
    return { valid: false, status: 'INVALID_PLAN', error: `Unsupported offline license plan: ${toSafeString(doc.plan)}` };
  }
  if (!VALID_PLANS[doc.plan].airGapped) {
    return { valid: false, status: 'OFFLINE_PLAN_NOT_ALLOWED', error: `Plan "${doc.plan}" does not support standalone offline .lic files.` };
  }
  if (!doc.licenseId || !doc.org || !doc.keyId || !Number.isInteger(doc.seats) || doc.seats < 1) {
    return { valid: false, status: 'MISSING_CLAIMS', error: 'License is missing required org/licenseId/keyId/seats claims.' };
  }
  if (!Number.isInteger(doc.graceDays) || doc.graceDays < 0 || doc.graceDays > 30) {
    return { valid: false, status: 'INVALID_GRACE_DAYS', error: 'License graceDays must be an integer between 0 and 30.' };
  }

  const graceDays = doc.graceDays;
  const issuedMs = parseStrictIsoTimestampMs(doc.issuedAt);
  const expiresMs = parseStrictIsoTimestampMs(doc.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, status: 'INVALID_DATES', error: 'License issuedAt/expiresAt timestamps are invalid.' };
  }

  let sigBytes;
  let pubKeyObj;
  try {
    sigBytes = fromBase64Url(doc.signature);
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      throw new Error(`Ed25519 signature must be exactly ${ED25519_SIG_BYTES} bytes`);
    }
    pubKeyObj = normalizePublicKeyObject(pubKeySource);
  } catch (err) {
    return { valid: false, status: 'INVALID_KEY_OR_SIG', error: err.message };
  }
  if (pubKeyObj.asymmetricKeyType !== 'ed25519' || sigBytes.length !== ED25519_SIG_BYTES) {
    return { valid: false, status: 'INVALID_KEY_OR_SIG', error: 'Ed25519 key type and 64-byte signature are required.' };
  }

  let verified = false;
  try {
    verified = crypto.verify(null, canonicalLicensePayload({ ...doc, graceDays }), pubKeyObj, sigBytes);
  } catch {
    verified = false;
  }
  if (!verified) {
    return { valid: false, status: 'INVALID_SIGNATURE', error: 'Ed25519 license signature verification failed.' };
  }

  if (nowMs + MAX_CLOCK_SKEW_MS < issuedMs) {
    return { valid: false, status: 'NOT_YET_VALID', error: `License is not valid until ${doc.issuedAt}.` };
  }

  const daysRemaining = Math.floor((expiresMs - nowMs) / MS_PER_DAY);
  const cleanClaims = {
    licenseId: doc.licenseId,
    plan: doc.plan,
    org: doc.org,
    seats: doc.seats,
    issuedAt: doc.issuedAt,
    expiresAt: doc.expiresAt,
    graceDays,
    keyId: doc.keyId,
  };

  if (nowMs > expiresMs) {
    const graceEndMs = expiresMs + graceDays * MS_PER_DAY;
    if (nowMs <= graceEndMs) {
      const graceLeft = Math.max(0, Math.ceil((graceEndMs - nowMs) / MS_PER_DAY));
      return {
        valid: true,
        status: 'GRACE_WARNING',
        warning: `License expired on ${doc.expiresAt}. Operating in ${graceDays}-day renewal grace window (${graceLeft}d left).`,
        daysRemaining,
        claims: cleanClaims,
      };
    }
    return {
      valid: false,
      status: 'EXPIRED',
      error: `License expired on ${doc.expiresAt} (past ${graceDays}-day grace window). See https://revclamp.com/apps for renewal details.`,
      daysRemaining,
    };
  }

  return {
    valid: true,
    status: 'VALID',
    warning: daysRemaining <= 30 ? `License expires in ${daysRemaining} days (${doc.expiresAt}).` : null,
    daysRemaining,
    claims: cleanClaims,
  };
}

export function loadAndVerifyLicenseFile(filePath, options = {}) {
  const rd = readBoundedRegularBytes(filePath, 65536);
  if (!rd.ok) {
    return { valid: false, status: 'UNREADABLE_FILE', error: rd.error };
  }
  if (rd.skippedBinary || rd.sizeBytes === 0) {
    return { valid: false, status: 'UNREADABLE_FILE', error: `License file "${filePath}" must be a non-empty UTF-8 file <= 64 KiB.` };
  }
  return verifyOfflineLicense(rd.text, options);
}
