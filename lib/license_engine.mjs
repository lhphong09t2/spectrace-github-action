/**
 * Deterministic Offline Ed25519 License Engine for RevClamp SpecTrace CI Gate.
 *
 * Security Invariants:
 * - Zero outbound network calls (100% offline verification via node:crypto).
 * - Pinned 44-byte Ed25519 SPKI DER public key verified at module load time (zero env pubkey override).
 * - Enforces Ed25519-only key type and exact 64-byte signature length before crypto.verify(null, ...).
 * - Refuses non-air-gapped plans (monthly Polar cache leases, starter) and out-of-range seats/graceDays fail-closed.
 */
import crypto from 'node:crypto';
import { readBoundedRegularBytes } from './rtm_scanner.mjs';
import { DANGEROUS_KEYS, parseStrictIsoTimestampMs, safeJsonParse, toSafeString } from './secret_redactor.mjs';

export const MS_PER_DAY = 86400000;
export const LICENSE_SCHEMA_VERSION = 1;
export const DEFAULT_GRACE_DAYS = 14;
export const MAX_CLOCK_SKEW_MS = 300000;
export const ED25519_SIG_BYTES = 64;
const MAX_LICENSE_JSON_DEPTH = 16;
const PRICING_URL = 'https://spectrace-cli.revclamp.com/#pricing';

export const VALID_PLANS = Object.freeze({
  team: { name: 'Team', priceLabel: 'Offline Team', maxFiles: 2500, maxSeats: 100, airGapped: true },
  enterprise: { name: 'Enterprise', priceLabel: 'Offline Enterprise', maxFiles: 5000, maxSeats: 1000, airGapped: true },
});

function isNonEmptyString(val) {
  return typeof val === 'string' && val.trim().length > 0;
}

function assertCleanObjectTree(rootObj, maxDepth = MAX_LICENSE_JSON_DEPTH) {
  const seen = new Set();
  const stack = [{ node: rootObj, depth: 1 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) {
      throw new Error(`JSON nesting depth exceeds maximum (${maxDepth})`);
    }
    if (seen.has(node)) {
      throw new Error('Cyclic object reference is not allowed');
    }
    seen.add(node);
    for (const k of Object.getOwnPropertyNames(node)) {
      if (DANGEROUS_KEYS.has(k)) {
        throw new Error(`Forbidden JSON key: ${k}`);
      }
      const child = node[k];
      if (child && typeof child === 'object') {
        stack.push({ node: child, depth: depth + 1 });
      }
    }
  }
}

function parseSafeLicenseObject(input) {
  if (typeof input === 'string') {
    let depth = 0;
    let inString = false;
    let escaped = false;
    for (let i = 0; i < input.length; i += 1) {
      const ch = input.charCodeAt(i);
      if (inString) {
        if (escaped) escaped = false;
        else if (ch === 92) escaped = true;
        else if (ch === 34) inString = false;
        continue;
      }
      if (ch === 34) {
        inString = true;
      } else if (ch === 123 || ch === 91) {
        depth += 1;
        if (depth > MAX_LICENSE_JSON_DEPTH) {
          return {
            ok: false,
            kind: 'structure',
            error: `License JSON nesting exceeds maximum depth (${MAX_LICENSE_JSON_DEPTH}).`,
          };
        }
      } else if (ch === 125 || ch === 93) {
        depth = Math.max(0, depth - 1);
      }
    }
    let parsed;
    try {
      parsed = JSON.parse(input, (key, value) => {
        if (DANGEROUS_KEYS.has(key)) {
          const err = new Error(`Forbidden JSON key: ${key}`);
          err.code = 'ERR_FORBIDDEN_KEY';
          throw err;
        }
        return value;
      });
    } catch (err) {
      if (err?.code === 'ERR_FORBIDDEN_KEY') {
        return { ok: false, kind: 'structure', error: 'License payload contains disallowed prototype keys.' };
      }
      return { ok: false, kind: 'json' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, kind: 'structure', error: 'License payload must be a JSON object.' };
    }
    try {
      const clean = safeJsonParse(input);
      return { ok: true, doc: clean };
    } catch {
      return { ok: false, kind: 'structure', error: 'License payload failed safe JSON validation.' };
    }
  }
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, kind: 'structure', error: 'License payload must be a JSON object.' };
  }
  try {
    assertCleanObjectTree(input, MAX_LICENSE_JSON_DEPTH);
  } catch (err) {
    return { ok: false, kind: 'structure', error: err?.message || 'License object failed structure validation.' };
  }
  return { ok: true, doc: input };
}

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
    } else if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      let jwk;
      try {
        jwk = safeJsonParse(trimmed);
      } catch {
        throw new Error('Invalid JSON JWK public verification key');
      }
      if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
        throw new Error('JWK public verification key must be an Ed25519 OKP public JWK');
      }
      keyObj = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
    } else {
      const spkiDer = Buffer.from(trimmed, 'base64');
      keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    }
  } else if (Buffer.isBuffer(publicKeyInput) || publicKeyInput instanceof Uint8Array) {
    const buf = Buffer.from(publicKeyInput);
    const maybePem = buf.toString('utf8').trim();
    if (maybePem.startsWith('-----BEGIN PUBLIC KEY-----')) {
      keyObj = crypto.createPublicKey(buf);
    } else if (maybePem.startsWith('{') && maybePem.endsWith('}')) {
      let jwk;
      try {
        jwk = safeJsonParse(maybePem);
      } catch {
        throw new Error('Invalid JSON JWK public verification key');
      }
      if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
        throw new Error('JWK public verification key must be an Ed25519 OKP public JWK');
      }
      keyObj = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
    } else {
      keyObj = crypto.createPublicKey({ key: buf, format: 'der', type: 'spki' });
    }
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

function parseEd25519PrivateJwk(jwkObj) {
  if (
    !jwkObj ||
    typeof jwkObj !== 'object' ||
    Array.isArray(jwkObj) ||
    jwkObj.kty !== 'OKP' ||
    jwkObj.crv !== 'Ed25519' ||
    typeof jwkObj.d !== 'string' ||
    !jwkObj.d.trim()
  ) {
    throw new Error('JWK private signing key must be an Ed25519 OKP private JWK');
  }
  const cleanJwk = { kty: 'OKP', crv: 'Ed25519', d: jwkObj.d };
  if (typeof jwkObj.x === 'string' && jwkObj.x.trim()) {
    cleanJwk.x = jwkObj.x;
  }
  return crypto.createPrivateKey({ key: cleanJwk, format: 'jwk' });
}

export function normalizePrivateKeyObject(privateKeyInput) {
  if (!privateKeyInput) {
    throw new Error('Missing Ed25519 private signing key');
  }
  let keyObj;
  if (privateKeyInput instanceof crypto.KeyObject) {
    keyObj = privateKeyInput;
  } else if (typeof privateKeyInput === 'string') {
    const trimmed = privateKeyInput.trim();
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      let jwk;
      try {
        jwk = safeJsonParse(trimmed);
      } catch {
        throw new Error('Invalid JSON JWK private signing key');
      }
      keyObj = parseEd25519PrivateJwk(jwk);
    } else {
      keyObj = crypto.createPrivateKey(trimmed);
    }
  } else if (Buffer.isBuffer(privateKeyInput) || privateKeyInput instanceof Uint8Array) {
    const trimmed = Buffer.from(privateKeyInput).toString('utf8').trim();
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      let jwk;
      try {
        jwk = safeJsonParse(trimmed);
      } catch {
        throw new Error('Invalid JSON JWK private signing key');
      }
      keyObj = parseEd25519PrivateJwk(jwk);
    } else {
      keyObj = crypto.createPrivateKey(privateKeyInput);
    }
  } else if (typeof privateKeyInput === 'object' && privateKeyInput.kty === 'OKP') {
    keyObj = parseEd25519PrivateJwk(privateKeyInput);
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
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    throw new Error('Offline license claims must be an object');
  }
  if (!isNonEmptyString(claims.licenseId) || !isNonEmptyString(claims.org) || !isNonEmptyString(claims.keyId)) {
    throw new Error('Offline license requires non-empty string licenseId, org, and keyId');
  }
  if (!isNonEmptyString(claims.plan)) {
    throw new Error('Offline license requires a non-empty string plan');
  }
  if (!isNonEmptyString(claims.issuedAt) || !isNonEmptyString(claims.expiresAt)) {
    throw new Error('Offline license requires non-empty string issuedAt and expiresAt timestamps');
  }
  if (!Number.isInteger(claims.seats) || claims.seats < 1) {
    throw new Error('Offline license seats must be a positive integer');
  }
  const graceDays = claims.graceDays === undefined ? DEFAULT_GRACE_DAYS : claims.graceDays;
  if (!Number.isInteger(graceDays) || graceDays < 0 || graceDays > 30) {
    throw new Error('graceDays must be an integer between 0 and 30');
  }
  const normalized = {
    version: Number(claims.version ?? LICENSE_SCHEMA_VERSION),
    licenseId: claims.licenseId.trim(),
    plan: claims.plan.trim(),
    org: claims.org.trim(),
    seats: claims.seats,
    issuedAt: claims.issuedAt.trim(),
    expiresAt: claims.expiresAt.trim(),
    graceDays,
    keyId: claims.keyId.trim(),
  };
  const sig = crypto.sign(null, canonicalLicensePayload(normalized), keyObj);
  return {
    ...normalized,
    signature: toBase64Url(sig),
  };
}

export function verifyOfflineLicense(licenseInput, options = {}) {
  const nowDate = options.nowDate === undefined ? new Date() : options.nowDate;
  const nowMs = nowDate instanceof Date ? nowDate.getTime() : Number.NaN;
  if (!Number.isFinite(nowMs)) {
    return { valid: false, status: 'INVALID_CLOCK', error: 'Evaluation clock timestamp is invalid.' };
  }
  const pubKeySource = options.publicKey || options.publicKeyPem || DEFAULT_PUBLIC_KEY_SPKI_B64;

  const parsed = parseSafeLicenseObject(licenseInput);
  if (!parsed.ok) {
    if (parsed.kind === 'json') {
      return {
        valid: false,
        status: 'MALFORMED_JSON',
        error: `License input is not valid JSON. Raw Polar license keys must first be activated into an offline Ed25519 .lic JSON file via "spectrace-pro license activate" (Team Annual $399/yr or Enterprise Annual $999/yr; see ${PRICING_URL}).`,
      };
    }
    return { valid: false, status: 'MALFORMED_LICENSE', error: parsed.error || 'License payload must be a JSON object.' };
  }
  const doc = parsed.doc;

  const rawKind = typeof doc.kind === 'string' ? doc.kind.trim().toLowerCase() : '';
  const rawType = typeof doc.type === 'string' ? doc.type.trim().toLowerCase() : '';
  const rawCadence = typeof doc.billingCadence === 'string' ? doc.billingCadence.trim().toLowerCase() : '';
  const rawMode = typeof doc.licenseMode === 'string' ? doc.licenseMode.trim().toLowerCase() : '';
  const rawPlan = typeof doc.plan === 'string' ? doc.plan.trim().toLowerCase() : '';

  if (
    rawKind === 'polar_cache_lease' ||
    rawType === 'polar_cache_lease' ||
    rawCadence === 'monthly' ||
    rawMode === 'online' ||
    rawPlan === 'team_monthly' ||
    rawPlan === 'starter'
  ) {
    return {
      valid: false,
      status: 'OFFLINE_PLAN_NOT_ALLOWED',
      error: `GitHub Action Pro requires an air-gapped Team Annual ($399/yr) or Enterprise Annual ($999/yr) offline Ed25519 .lic JSON file. Team Monthly ($39/mo) 7-day Polar cache leases are CLI-only. Activate an annual license via "spectrace-pro license activate" or view plans at ${PRICING_URL}.`,
    };
  }

  if (doc.version !== LICENSE_SCHEMA_VERSION) {
    return {
      valid: false,
      status: 'UNSUPPORTED_VERSION',
      error: `Unsupported license schema version: ${toSafeString(doc.version).slice(0, 32)}`,
    };
  }
  if (!Object.hasOwn(VALID_PLANS, toSafeString(doc.plan))) {
    return {
      valid: false,
      status: 'INVALID_PLAN',
      error: `Unsupported offline license plan: ${toSafeString(doc.plan).slice(0, 32)}`,
    };
  }
  const planSpec = VALID_PLANS[doc.plan];
  if (!planSpec.airGapped) {
    return {
      valid: false,
      status: 'OFFLINE_PLAN_NOT_ALLOWED',
      error: `GitHub Action Pro requires an air-gapped Team Annual ($399/yr) or Enterprise Annual ($999/yr) offline Ed25519 .lic JSON file. Team Monthly ($39/mo) 7-day Polar cache leases are CLI-only. Upgrade or view plans at ${PRICING_URL}.`,
    };
  }
  if (!isNonEmptyString(doc.licenseId) || !isNonEmptyString(doc.org) || !isNonEmptyString(doc.keyId)) {
    return {
      valid: false,
      status: 'MISSING_CLAIMS',
      error: 'License is missing required non-empty string org/licenseId/keyId claims.',
    };
  }
  if (!Number.isInteger(doc.seats) || doc.seats < 1 || doc.seats > planSpec.maxSeats) {
    return {
      valid: false,
      status: 'INVALID_SEATS',
      error: `License seats must be an integer between 1 and ${planSpec.maxSeats} for plan "${doc.plan}".`,
    };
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

  if (nowMs + MAX_CLOCK_SKEW_MS < issuedMs) {
    return {
      valid: false,
      status: 'NOT_YET_VALID',
      error: `License is not valid until ${doc.issuedAt}.`,
      claims: cleanClaims,
    };
  }

  const daysRemaining = Math.floor((expiresMs - nowMs) / MS_PER_DAY);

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
      error: `License expired on ${doc.expiresAt} (past ${graceDays}-day grace window). Renew at ${PRICING_URL}.`,
      daysRemaining,
      claims: cleanClaims,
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
