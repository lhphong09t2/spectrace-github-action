/**
 * Deterministic Requirements Traceability Matrix (RTM), Spec-Drift, Policy Engine (ST-001..ST-007),
 * Canonical Sorted-Key JSON, SARIF v2.1.0, and OWASP Formula-Safe CSV Export Engine.
 *
 * Security & Determinism Invariants:
 * - Zero external dependencies, zero console output, pure 7-bit ASCII.
 * - Locale-independent UTF-16 code-unit sorting across all keys, requirements, links, and violations.
 * - Zero-echo secret redaction on requirement titles/bodies, commits, PR metadata, baseline entries,
 *   and discovery notices BEFORE emitting any output surface.
 * - OWASP CSV strips C0/DEL control bytes and lone UTF-16 surrogates BEFORE formula trigger detection,
 *   prepends UTF-8 BOM (\uFEFF), and writes CRLF (\r\n) line endings.
 */
import crypto from 'node:crypto';
import { normalizePrivateKeyObject, toBase64Url } from './license_engine.mjs';
import { cmpCodeUnits } from './rtm_scanner.mjs';
import {
  DANGEROUS_KEYS,
  parseStrictIsoTimestampMs,
  redactReleaseText,
  safePercentDecodeBounded,
  stripBidiControls,
  stripControlAndSurrogates,
  stripInvisibleUnicode,
  toSafeString,
} from './secret_redactor.mjs';

export const RTM_SCHEMA_VERSION = '1.0.0';
export const WAIVABLE_RULES = Object.freeze(new Set(['ST-001', 'ST-002', 'ST-003', 'ST-004', 'ST-005']));
export const NON_WAIVABLE_RULES = Object.freeze(new Set(['ST-006', 'ST-007']));
export const ALLOWED_POLICY_KEYS = Object.freeze(new Set(['waivers']));
export const ALLOWED_WAIVER_KEYS = Object.freeze(
  new Set(['rule', 'ruleId', 'target', 'bodySha256', 'sha256', 'owner', 'reason', 'expiresAt'])
);
const SARIF_INFO_URI = 'https://spectrace-cli.revclamp.com/';

export const POLICY_RULES = Object.freeze({
  'ST-001': {
    id: 'ST-001',
    control: 'IEC 62304 5.2 / FDA 21 CFR 820.30',
    title: 'No requirements discovered in specification path',
    severity: 'error',
  },
  'ST-002': {
    id: 'ST-002',
    control: 'IEC 62304 5.5 / ISO 26262-6',
    title: 'Requirement missing forward code implementation link',
    severity: 'error',
  },
  'ST-003': {
    id: 'ST-003',
    control: 'FDA 21 CFR Part 11 / IEC 62304 5.7',
    title: 'Requirement missing verification test link',
    severity: 'error',
  },
  'ST-004': {
    id: 'ST-004',
    control: 'SOC 2 CC8.1 / ISO 26262-8',
    title: 'Orphan requirement ID referenced in code or tests',
    severity: 'error',
  },
  'ST-005': {
    id: 'ST-005',
    control: 'FDA 21 CFR 820.30(i) / Spec Drift',
    title: 'Requirement specification body SHA-256 drifted vs baseline RTM',
    severity: 'error',
  },
  'ST-006': {
    id: 'ST-006',
    control: 'SOC 2 CC6.1',
    title: 'Exposed secret detected and scrubbed in traceability metadata',
    severity: 'error',
  },
  'ST-007': {
    id: 'ST-007',
    control: 'Licensing Gate',
    title: 'Pro enterprise RTM feature requested without valid Pro offline license',
    severity: 'error',
  },
});

const CSV_FORMULA_TRIGGER_RE =
  /^[\s\p{Cf}\u0000-\u001F\u007F-\u009F\u00AD\u034F\u180E]*[=+\-@|\t\r\n\u2212\uFE62\uFE63\uFE66\uFE6B\uFF1D\uFF0B\uFF0D\uFF20\uFF5C]/u;

export function stripC0AndLoneSurrogates(rawValue) {
  return stripControlAndSurrogates(rawValue);
}

export function neutralizeOwaspCsvCell(rawValue, scrub = (s) => toSafeString(s)) {
  const scrubbed = scrub(toSafeString(rawValue));
  const clean = stripBidiControls(stripControlAndSurrogates(scrubbed))
    .replace(/\r\n/g, ' ')
    .replace(/[\r\n\u2028\u2029]/g, ' ');
  if (CSV_FORMULA_TRIGGER_RE.test(scrubbed) || CSV_FORMULA_TRIGGER_RE.test(clean)) {
    return `'${clean}`;
  }
  return clean;
}

function escapeCsvField(rawValue, scrub) {
  const safe = neutralizeOwaspCsvCell(rawValue, scrub);
  if (safe.includes(',') || safe.includes('"') || safe.includes('\n') || safe.includes('\r')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function canonicalizeObject(value) {
  if (value === null || value === undefined || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeObject(item));
  }
  const out = Object.create(null);
  const keys = Object.keys(value).sort(cmpCodeUnits);
  for (const k of keys) {
    if (DANGEROUS_KEYS.has(k)) continue;
    if (value[k] !== undefined) out[k] = canonicalizeObject(value[k]);
  }
  return out;
}

export function canonicalJsonStringify(value) {
  return JSON.stringify(canonicalizeObject(value), null, 2) + '\n';
}

function pct(num, den) {
  if (!den || den <= 0) return 0;
  return Number(((num / den) * 100).toFixed(1));
}

export function deepSanitizeStrings(value, fn) {
  if (typeof value === 'string') {
    return fn(value);
  }
  if (value === null || value === undefined || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepSanitizeStrings(item, fn));
  }
  const out = Object.create(null);
  for (const k of Object.keys(value)) {
    if (DANGEROUS_KEYS.has(k)) continue;
    if (value[k] !== undefined) {
      out[k] = deepSanitizeStrings(value[k], fn);
    }
  }
  return out;
}

function parsePositivePrNumber(raw) {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    const n = Number(raw.trim());
    return Number.isSafeInteger(n) && n > 0 ? n : null;
  }
  return null;
}

function normalizeWaivers(proPolicy, hasProLicense, nowMs, scrubText) {
  const active = [];
  const expiredWaivers = [];
  if (!hasProLicense || !proPolicy || typeof proPolicy !== 'object' || !Array.isArray(proPolicy.waivers)) {
    return { active, expiredWaivers };
  }
  for (const w of proPolicy.waivers) {
    if (!w || typeof w !== 'object' || Array.isArray(w)) continue;
    const ruleId = stripInvisibleUnicode(toSafeString(w.ruleId ?? w.rule)).trim().toUpperCase();
    const target = stripInvisibleUnicode(toSafeString(w.target)).trim();
    // ST-006 (secret leaks) and ST-007 (licensing gate) are strictly non-waivable; wildcard '*' target is forbidden
    if (!ruleId || NON_WAIVABLE_RULES.has(ruleId) || !WAIVABLE_RULES.has(ruleId)) continue;
    if (!target || target === '*') continue;
    const rawSha = w.bodySha256 ?? w.sha256;
    const bodySha256 = rawSha ? toSafeString(rawSha).trim().toLowerCase() : null;
    if (bodySha256 && !/^[a-f0-9]{64}$/.test(bodySha256)) continue;
    const ownerRaw = toSafeString(w.owner).trim();
    const reasonRaw = toSafeString(w.reason).trim();
    const expRaw = toSafeString(w.expiresAt).trim();
    if (!ownerRaw || !reasonRaw || !expRaw) continue;
    const expMs = parseStrictIsoTimestampMs(expRaw);
    if (!Number.isFinite(expMs)) continue;
    if (expMs <= nowMs) {
      expiredWaivers.push({
        bodySha256: bodySha256 ? scrubText(bodySha256) : null,
        expiresAt: scrubText(expRaw),
        owner: scrubText(ownerRaw),
        reason: scrubText(reasonRaw),
        ruleId,
        target: scrubText(target),
      });
      continue;
    }
    active.push({
      ruleId,
      target: scrubText(target),
      bodySha256,
      owner: scrubText(ownerRaw),
      reason: scrubText(reasonRaw),
      expiresAt: scrubText(expRaw),
    });
  }
  expiredWaivers.sort((a, b) => cmpCodeUnits(a.ruleId, b.ruleId) || cmpCodeUnits(a.target, b.target));
  return { active, expiredWaivers };
}

function isWaived(waivers, ruleId, target, bodySha256 = null) {
  if (NON_WAIVABLE_RULES.has(ruleId)) return null;
  for (const w of waivers) {
    if (w.ruleId !== ruleId) continue;
    if (w.target !== target) continue;
    if (w.bodySha256 && bodySha256 && w.bodySha256 !== bodySha256) continue;
    if (w.bodySha256 && !bodySha256) continue;
    return w;
  }
  return null;
}

function extractCommitReqLinks(commits, reqIdRegex, scrubText) {
  const byReq = new Map();
  const cleanCommits = [];
  if (!Array.isArray(commits)) return { byReq, cleanCommits };

  for (const c of commits) {
    if (!c || typeof c !== 'object') continue;
    const sha = scrubText(toSafeString(c.sha).trim()).slice(0, 40);
    const author = scrubText(toSafeString(c.author).trim()).slice(0, 128);
    const message = stripInvisibleUnicode(scrubText(toSafeString(c.message || c.title).trim()));
    reqIdRegex.lastIndex = 0;
    const ids = new Set();
    let m;
    while ((m = reqIdRegex.exec(message)) !== null) {
      if (!m[0]) break;
      ids.add(m[0]);
    }
    reqIdRegex.lastIndex = 0;
    const sortedIds = [...ids].sort(cmpCodeUnits);
    cleanCommits.push({ sha, author, linkedRequirements: sortedIds });
    for (const id of sortedIds) {
      if (!byReq.has(id)) byReq.set(id, []);
      if (sha) byReq.get(id).push(sha);
    }
  }
  cleanCommits.sort((a, b) => cmpCodeUnits(a.sha, b.sha) || cmpCodeUnits(a.author, b.author));
  return { byReq, cleanCommits };
}

/**
 * Builds deterministic canonical Requirements Traceability Matrix and evaluates ST-001..ST-007.
 */
export function buildTraceabilityMatrix(input) {
  const hasExplicitTs = input.timestampUtc !== undefined && input.timestampUtc !== null && input.timestampUtc !== '';
  const nowIso = hasExplicitTs ? String(input.timestampUtc).trim() : new Date().toISOString();
  const nowMs = hasExplicitTs ? parseStrictIsoTimestampMs(nowIso) : Date.parse(nowIso);
  if (!Number.isFinite(nowMs)) {
    throw new Error('Invalid evaluation clock timestamp.');
  }
  const rawSecrets = new Set();
  const secretCategories = new Set();
  let totalScrubCount = 0;
  const extraScrub = typeof input.scrubSecret === 'function' ? input.scrubSecret : null;

  const scrubText = (val) => {
    let text = toSafeString(val);
    if (extraScrub) {
      const pre = extraScrub(text);
      if (pre !== text) {
        totalScrubCount += 1;
        secretCategories.add('registered_secret');
        text = pre;
      }
    }
    const res = redactReleaseText(text);
    if (res.secretRedactionCount > 0) {
      totalScrubCount += res.secretRedactionCount;
      for (const cat of res.categories) {
        if (cat !== 'email_pii') secretCategories.add(cat);
      }
    }
    if (res.rawSecrets.size > 0) {
      for (const s of res.rawSecrets) rawSecrets.add(s);
    }
    text = res.redactedText;
    if (extraScrub) {
      const post = extraScrub(text);
      if (post !== text) {
        totalScrubCount += 1;
        secretCategories.add('registered_secret');
        text = post;
      }
    }
    return stripBidiControls(text);
  };

  // Scrub discovery notices first so secret filenames in notices also trip ST-006
  const cleanNotices = (input.notices || []).map((n) => scrubText(n));

  // Scrub PR metadata if present and collect PR requirement links
  const prLinkedIds = new Set();
  let cleanPr = null;
  if (input.prMetadata && typeof input.prMetadata === 'object') {
    const prTitle = scrubText(toSafeString(input.prMetadata.title));
    const prBody = scrubText(toSafeString(input.prMetadata.body));
    const prAuthor = scrubText(toSafeString(input.prMetadata.author));
    if (input.reqIdRegex) {
      const combined = stripInvisibleUnicode(`${prTitle}\n${prBody}`);
      input.reqIdRegex.lastIndex = 0;
      let m;
      while ((m = input.reqIdRegex.exec(combined)) !== null) {
        if (!m[0]) break;
        prLinkedIds.add(m[0]);
      }
      input.reqIdRegex.lastIndex = 0;
    }
    cleanPr = {
      author: prAuthor,
      linkedRequirements: [...prLinkedIds].sort(cmpCodeUnits),
      number: parsePositivePrNumber(input.prMetadata.number),
      title: prTitle.slice(0, 256),
    };
  }

  // Scrub commits & extract commit-level requirement links
  const { byReq: commitByReq, cleanCommits } = extractCommitReqLinks(
    input.commits || [],
    input.reqIdRegex,
    scrubText
  );

  // Map code and test refs by requirement ID
  const codeByReq = new Map();
  const testByReq = new Map();
  const validReqIds = new Set();

  for (const r of input.requirements || []) {
    validReqIds.add(r.id);
  }

  const orphans = [];
  const orphanSeen = new Set();

  for (const ref of input.codeRefs || []) {
    const cleanFile = scrubText(ref.file);
    if (!validReqIds.has(ref.reqId)) {
      const k = `code\0${ref.reqId}\0${cleanFile}\0${ref.line}`;
      if (!orphanSeen.has(k)) {
        orphanSeen.add(k);
        orphans.push({
          file: cleanFile,
          id: scrubText(ref.reqId),
          kind: 'code',
          line: Number(ref.line) || 1,
        });
      }
      continue;
    }
    if (!codeByReq.has(ref.reqId)) codeByReq.set(ref.reqId, []);
    codeByReq.get(ref.reqId).push({
      annotationType: ref.annotationType || 'reference',
      file: cleanFile,
      line: Number(ref.line) || 1,
    });
  }

  for (const ref of input.testRefs || []) {
    const cleanFile = scrubText(ref.file);
    if (!validReqIds.has(ref.reqId)) {
      const k = `test\0${ref.reqId}\0${cleanFile}\0${ref.line}`;
      if (!orphanSeen.has(k)) {
        orphanSeen.add(k);
        orphans.push({
          file: cleanFile,
          id: scrubText(ref.reqId),
          kind: 'test',
          line: Number(ref.line) || 1,
        });
      }
      continue;
    }
    if (!testByReq.has(ref.reqId)) testByReq.set(ref.reqId, []);
    testByReq.get(ref.reqId).push({
      annotationType: ref.annotationType || 'reference',
      file: cleanFile,
      line: Number(ref.line) || 1,
    });
  }

  orphans.sort((a, b) => cmpCodeUnits(a.id, b.id) || cmpCodeUnits(a.file, b.file) || a.line - b.line || cmpCodeUnits(a.kind, b.kind));

  // Baseline SHA-256 map (scrubbed zero-echo, invisible-Unicode normalized IDs)
  const baselineById = new Map();
  if (input.baselineRtm && typeof input.baselineRtm === 'object' && Array.isArray(input.baselineRtm.requirements)) {
    for (const br of input.baselineRtm.requirements) {
      if (!br || typeof br !== 'object') continue;
      const bId = scrubText(stripInvisibleUnicode(toSafeString(br.id)).trim());
      const bSha = scrubText(toSafeString(br.bodySha256).trim()).toLowerCase();
      const bSource = scrubText(toSafeString(br.sourceFile).trim());
      if (bId && bSha) {
        baselineById.set(bId, { bodySha256: bSha, sourceFile: bSource });
      }
    }
  }

  const { active: waivers, expiredWaivers } = normalizeWaivers(
    input.proPolicy,
    Boolean(input.hasProLicense),
    nowMs,
    scrubText
  );
  const violations = [];
  const waivedViolations = [];

  const pushPolicyFinding = (ruleId, target, message, file = null, line = null, bodySha256 = null) => {
    const rule = POLICY_RULES[ruleId];
    const cleanTarget = scrubText(target);
    const cleanMessage = scrubText(message);
    const cleanFile = file ? scrubText(file) : null;
    const matchedWaiver = isWaived(waivers, ruleId, cleanTarget, bodySha256);
    if (matchedWaiver) {
      waivedViolations.push({
        control: rule.control,
        expiresAt: scrubText(matchedWaiver.expiresAt),
        file: cleanFile,
        line: line || null,
        message: cleanMessage,
        owner: scrubText(matchedWaiver.owner),
        ruleId,
        target: cleanTarget,
        waiverReason: scrubText(matchedWaiver.reason),
      });
      return;
    }
    violations.push({
      control: rule.control,
      file: cleanFile,
      line: line || null,
      message: cleanMessage,
      ruleId,
      severity: rule.severity,
      target: cleanTarget,
    });
  };

  // Build normalized requirement rows
  const requirements = [];
  let forwardCoveredCount = 0;
  let verifiedCount = 0;
  let driftedCount = 0;

  for (const r of input.requirements || []) {
    // Scrub title, rawBody (for ST-006 detection without echoing body!), priority, status, sourceFile
    const cleanId = scrubText(r.id);
    const cleanTitle = scrubText(r.title).slice(0, 512);
    scrubText(r.rawBody);
    const cleanPriority = scrubText(r.priority).slice(0, 64);
    const cleanStatus = scrubText(r.status).slice(0, 64);
    const cleanSourceFile = scrubText(r.sourceFile);

    const codeLinks = (codeByReq.get(r.id) || [])
      .slice()
      .sort((a, b) => cmpCodeUnits(a.file, b.file) || a.line - b.line);
    const testLinks = (testByReq.get(r.id) || [])
      .slice()
      .sort((a, b) => cmpCodeUnits(a.file, b.file) || a.line - b.line);
    const commitLinks = [...new Set(commitByReq.get(r.id) || [])].sort(cmpCodeUnits);

    const forwardCovered = codeLinks.length > 0;
    const verified = testLinks.length > 0;
    if (forwardCovered) forwardCoveredCount += 1;
    if (verified) verifiedCount += 1;

    const hasBaseline = Boolean(input.baselineRtm && typeof input.baselineRtm === 'object' && Array.isArray(input.baselineRtm.requirements));
    const baselineEntry = baselineById.get(cleanId) || null;
    const mutatedDrift = Boolean(baselineEntry && baselineEntry.bodySha256 !== r.bodySha256);
    const unapprovedAddition = Boolean(hasBaseline && !baselineEntry);
    const drifted = mutatedDrift || unapprovedAddition;
    if (mutatedDrift) {
      driftedCount += 1;
      pushPolicyFinding(
        'ST-005',
        cleanId,
        `Requirement ${cleanId} body SHA-256 drifted (${r.bodySha256.slice(0, 12)} != baseline ${baselineEntry.bodySha256.slice(0, 12)}).`,
        cleanSourceFile,
        r.line,
        r.bodySha256
      );
    } else if (unapprovedAddition) {
      driftedCount += 1;
      pushPolicyFinding(
        'ST-005',
        cleanId,
        `Requirement ${cleanId} (${r.bodySha256.slice(0, 12)}) is an unapproved addition missing from frozen baseline RTM.`,
        cleanSourceFile,
        r.line,
        r.bodySha256
      );
    }

    if (input.requireCodeLink && !forwardCovered) {
      pushPolicyFinding(
        'ST-002',
        cleanId,
        `Requirement ${cleanId} has no forward source code implementation link.`,
        cleanSourceFile,
        r.line,
        r.bodySha256
      );
    }
    if (input.requireTestLink && !verified) {
      pushPolicyFinding(
        'ST-003',
        cleanId,
        `Requirement ${cleanId} has no verification test link.`,
        cleanSourceFile,
        r.line,
        r.bodySha256
      );
    }

    requirements.push({
      baselineSha256: baselineEntry ? baselineEntry.bodySha256 : null,
      bodySha256: r.bodySha256,
      codeLinks,
      commitLinks,
      drifted,
      forwardCovered,
      id: cleanId,
      line: Number(r.line) || 1,
      prLinked: prLinkedIds.has(r.id),
      priority: cleanPriority,
      sourceFile: cleanSourceFile,
      status: cleanStatus,
      testLinks,
      title: cleanTitle,
      verified,
    });
  }

  requirements.sort((a, b) => cmpCodeUnits(a.id, b.id));

  // Baseline requirements removed from current specs also trigger ST-005
  const currentReqSet = new Set(requirements.map((r) => r.id));
  const baselineKeys = [...baselineById.keys()].sort(cmpCodeUnits);
  for (const bId of baselineKeys) {
    if (!currentReqSet.has(bId)) {
      const bEntry = baselineById.get(bId);
      driftedCount += 1;
      pushPolicyFinding(
        'ST-005',
        bId,
        `Baseline requirement ${bId} (${bEntry.bodySha256.slice(0, 12)}) was removed from current specifications.`,
        bEntry.sourceFile || 'baseline-rtm',
        1,
        bEntry.bodySha256
      );
    }
  }

  // ST-001: No requirements found
  if (requirements.length === 0) {
    pushPolicyFinding('ST-001', 'spec-path', 'No requirements were discovered in spec-path.', 'spec-path', 1);
  }

  // ST-004: Orphan requirement IDs
  if (input.failOnOrphan) {
    for (const o of orphans) {
      pushPolicyFinding(
        'ST-004',
        o.id,
        `Orphan requirement ID ${o.id} referenced in ${o.kind} file ${o.file}:${o.line} does not exist in spec-path.`,
        o.file,
        o.line
      );
    }
  }

  // ST-007: Pro-only enterprise features without valid Pro offline .lic
  if (input.proFeatureViolation) {
    pushPolicyFinding('ST-007', 'license', input.proFeatureViolation, 'action.yml', 1);
  }

  // ST-006: Secret detected and scrubbed in ANY spec/commit/PR/baseline/notice metadata
  if (totalScrubCount > 0) {
    const cats = [...secretCategories].sort(cmpCodeUnits).join(', ');
    pushPolicyFinding(
      'ST-006',
      'metadata',
      `Detected and scrubbed ${totalScrubCount} secret(s) (${cats || 'credential'}) in traceability metadata; raw values withheld.`,
      'spec-path',
      1
    );
  }

  violations.sort(
    (a, b) =>
      cmpCodeUnits(a.ruleId, b.ruleId) ||
      cmpCodeUnits(a.target, b.target) ||
      cmpCodeUnits(a.file || '', b.file || '') ||
      (a.line || 0) - (b.line || 0)
  );
  waivedViolations.sort(
    (a, b) => cmpCodeUnits(a.ruleId, b.ruleId) || cmpCodeUnits(a.target, b.target)
  );

  const summary = {
    driftedCount,
    forwardCoveragePct: pct(forwardCoveredCount, requirements.length),
    forwardCoveredCount,
    orphanCount: orphans.length,
    requirementCount: requirements.length,
    scrubbedSecretCount: totalScrubCount,
    verificationCoveragePct: pct(verifiedCount, requirements.length),
    verifiedCount,
    violationCount: violations.length,
    waivedCount: waivedViolations.length,
  };

  const rawBasePayload = {
    commits: cleanCommits,
    complianceStandards: 'FDA 21 CFR Part 11 / IEC 62304 / ISO 26262 / SOC 2 CC8.1',
    generator: 'revclamp-spectrace-github-action',
    orphans,
    pullRequest: cleanPr,
    repository: scrubText(String(input.repository || '')),
    requirements,
    schemaVersion: RTM_SCHEMA_VERSION,
    summary,
    timestampUtc: stripBidiControls(nowIso),
    violations,
    waivedViolations,
  };

  // Pre-serialization defense-in-depth scrub & BiDi stripping BEFORE hashing and signing
  const basePayload = canonicalizeObject(
    deepSanitizeStrings(rawBasePayload, (s) => stripBidiControls(extraScrub ? extraScrub(s) : s))
  );

  const canonicalPayloadJson = canonicalJsonStringify(basePayload);
  const matrixSha256 = crypto.createHash('sha256').update(canonicalPayloadJson, 'utf8').digest('hex');

  let attestationSignature = null;
  if (input.signingPrivateKey && input.hasProLicense) {
    const privKeyObj = normalizePrivateKeyObject(input.signingPrivateKey);
    const sigBytes = crypto.sign(null, Buffer.from(canonicalPayloadJson, 'utf8'), privKeyObj);
    const pubDer = crypto.createPublicKey(privKeyObj).export({ format: 'der', type: 'spki' });
    const keyFingerprintSha256 = crypto.createHash('sha256').update(pubDer).digest('hex');
    attestationSignature = {
      algorithm: 'Ed25519',
      keyFingerprintSha256,
      matrixSha256,
      signatureBase64Url: toBase64Url(sigBytes),
    };
  }

  const fullManifest = {
    ...basePayload,
    ...(attestationSignature ? { attestationSignature } : {}),
    matrix_sha256: matrixSha256,
  };

  return {
    canonicalJson: canonicalJsonStringify(fullManifest),
    cleanNotices,
    expiredWaivers,
    manifest: fullManifest,
    matrixSha256,
    orphans: basePayload.orphans,
    passed: basePayload.violations.length === 0,
    rawSecrets,
    requirements: basePayload.requirements,
    summary: basePayload.summary,
    violations: basePayload.violations,
    waivedViolations: basePayload.waivedViolations,
  };
}

export function hasPathTraversalSegment(rawPath) {
  const s = toSafeString(rawPath);
  if (!s) return true;
  if (s.includes('\0')) return true;
  if (/%2e%2e|%2f|%5c/i.test(s)) return true;
  const decoded = safePercentDecodeBounded(s, 3);
  if (decoded.includes('\0')) return true;
  if (/%2e%2e|%2f|%5c/i.test(decoded)) return true;
  const norm = decoded.replace(/\\/g, '/');
  if (norm.startsWith('/') || /^[A-Za-z]:/.test(norm) || /^file:\/\//i.test(norm)) {
    return true;
  }
  for (const seg of norm.split('/')) {
    const cleanSeg = stripInvisibleUnicode(seg).trim();
    if (cleanSeg === '..') return true;
  }
  return false;
}

export function sanitizeSarifUri(rawPath, fallback = 'workspace', extraScrub = null) {
  const preScrubbed = typeof extraScrub === 'function' ? extraScrub(toSafeString(rawPath)) : toSafeString(rawPath);
  const decoded = safePercentDecodeBounded(preScrubbed, 3)
    .replace(/\\/g, '/')
    .replace(/^file:\/+/i, '')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const segments = decoded
    .split('/')
    .map((seg) => stripBidiControls(stripControlAndSurrogates(seg)))
    .filter((seg) => {
      const check = stripInvisibleUnicode(seg).trim();
      return check && check !== '.' && check !== '..';
    });
  let joined = redactReleaseText(segments.join('/')).redactedText;
  if (typeof extraScrub === 'function') {
    joined = extraScrub(joined);
  }
  return stripBidiControls(stripControlAndSurrogates(joined)) || fallback;
}

function scrubSarifField(rawValue, extraScrub = null) {
  let s = toSafeString(rawValue);
  if (typeof extraScrub === 'function') s = extraScrub(s);
  s = redactReleaseText(s).redactedText;
  if (typeof extraScrub === 'function') s = extraScrub(s);
  return stripBidiControls(stripControlAndSurrogates(s));
}

/**
 * Formats SARIF v2.1.0 report for GitHub Code Scanning (zero-echo).
 */
export function formatSarif(rtm, actionVersion = '1.0.4', options = {}) {
  const extraScrub = typeof options?.scrub === 'function' ? options.scrub : null;
  const rules = Object.values(POLICY_RULES)
    .sort((a, b) => cmpCodeUnits(a.id, b.id))
    .map((r) => ({
      id: r.id,
      name: r.id,
      shortDescription: { text: r.title },
      fullDescription: { text: `${r.title} (${r.control})` },
      defaultConfiguration: { level: r.severity },
      properties: { control: r.control },
    }));

  const violations = Array.isArray(rtm?.violations) ? rtm.violations : [];
  const results = violations.map((v) => ({
    ruleId: scrubSarifField(v.ruleId, extraScrub),
    level: v.severity || 'error',
    message: {
      text: `[${scrubSarifField(v.control, extraScrub)}] (${scrubSarifField(v.target, extraScrub)}): ${scrubSarifField(v.message, extraScrub)}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: sanitizeSarifUri(v.file || 'spec-path', 'workspace', extraScrub) },
          region: { startLine: Number(v.line) > 0 ? Number(v.line) : 1 },
        },
      },
    ],
  }));

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'RevClamp SpecTrace CI Gate',
              version: actionVersion,
              informationUri: SARIF_INFO_URI,
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2
  ) + '\n';
}

/**
 * Formats OWASP formula-safe CSV traceability matrix with UTF-8 BOM and CRLF line endings.
 */
export function formatOwaspCsv(rtm, scrub = (s) => String(s ?? '')) {
  const headers = [
    'REQ-ID',
    'Title',
    'Priority',
    'Status',
    'Source File',
    'Code Links',
    'Test Links',
    'Forward Covered',
    'Verified',
    'Spec Drift',
    'Body SHA-256',
  ];
  const lines = [headers.map((h) => escapeCsvField(h, scrub)).join(',')];

  for (const r of rtm.requirements) {
    const codeStr = r.codeLinks.map((l) => `${l.file}:${l.line}`).join('; ');
    const testStr = r.testLinks.map((l) => `${l.file}:${l.line}`).join('; ');
    lines.push(
      [
        r.id,
        r.title,
        r.priority,
        r.status,
        `${r.sourceFile}:${r.line}`,
        codeStr,
        testStr,
        r.forwardCovered ? 'YES' : 'NO',
        r.verified ? 'YES' : 'NO',
        r.drifted ? 'DRIFT' : 'OK',
        r.bodySha256,
      ]
        .map((cell) => escapeCsvField(cell, scrub))
        .join(',')
    );
  }

  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

/**
 * Concise zero-echo terminal output summary.
 */
export function formatTerminal(rtm, licenseBanner, notices = null) {
  const cleanLine = (val) =>
    stripBidiControls(
      stripControlAndSurrogates(
        redactReleaseText(val).redactedText.replace(/[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]+/g, ' ')
      )
    );
  const s = rtm.summary;
  const lines = [
    `RevClamp SpecTrace CI Gate [${rtm.passed ? 'PASS' : 'FAIL'}]`,
    `Tier: ${cleanLine(licenseBanner)}`,
    `Requirements: ${s.requirementCount} | Forward Coverage: ${s.forwardCoveragePct}% (${s.forwardCoveredCount}/${s.requirementCount}) | Verification Coverage: ${s.verificationCoveragePct}% (${s.verifiedCount}/${s.requirementCount})`,
    `Orphans: ${s.orphanCount} | Spec Drift: ${s.driftedCount} | Violations: ${s.violationCount} | Waived: ${s.waivedCount}`,
    `Matrix SHA-256: ${cleanLine(rtm.matrixSha256)}`,
  ];
  if (rtm.manifest.attestationSignature) {
    lines.push(
      `Org Signature: Ed25519 (${cleanLine(rtm.manifest.attestationSignature.signatureBase64Url).slice(0, 16)}...)`
    );
  }
  for (const v of rtm.violations) {
    lines.push(`  - [${cleanLine(v.ruleId)}] (${cleanLine(v.target)}) ${cleanLine(v.message)}`);
  }
  const noticeList =
    Array.isArray(notices) && notices.length > 0
      ? notices
      : Array.isArray(rtm.cleanNotices) && rtm.cleanNotices.length > 0
        ? rtm.cleanNotices
        : [];
  if (noticeList.length > 0) {
    lines.push('Notices:');
    for (const n of noticeList) {
      lines.push(`  - ${cleanLine(n)}`);
    }
  }
  return lines.join('\n') + '\n';
}
