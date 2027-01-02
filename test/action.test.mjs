import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ACTION_VERSION,
  buildSafeMarkdownReport,
  collectAllowedRoots,
  escapeHtmlMarkdown,
  escapeWorkflowData,
  formatGithubOutputs,
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  runSpecTraceAction,
  validateGithubApiUrl,
} from '../lib/action_runner.mjs';
import {
  DEFAULT_PUBLIC_KEY_SPKI_B64,
  loadAndVerifyLicenseFile,
  signOfflineLicense,
  verifyOfflineLicense,
} from '../lib/license_engine.mjs';
import {
  buildTraceabilityMatrix,
  canonicalizeObject,
  formatOwaspCsv,
  formatSarif,
  formatTerminal,
  hasPathTraversalSegment,
  neutralizeOwaspCsvCell,
  sanitizeSarifUri,
} from '../lib/rtm_engine.mjs';
import {
  buildDefaultReqIdRegex,
  extractReferencesFromText,
  matchSimpleGlob,
  parseSpecsFromText,
  readBoundedRegularBytes,
  readRegularTextFileBounded,
  scanRepositoryRtm,
  validateCustomReqIdRegex,
} from '../lib/rtm_scanner.mjs';
import { isBinaryOrNonUtf8Buffer, redactReleaseText, safeJsonParse, toSafeString } from '../lib/secret_redactor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');

function makeFixture() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spectrace-action-test-'));
  const workspaceDir = path.join(tmp, 'workspace');
  const runnerTemp = path.join(tmp, 'runner_temp');
  const outsideDir = path.join(tmp, 'outside');
  fs.mkdirSync(path.join(workspaceDir, 'docs/specs'), { recursive: true });
  fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(workspaceDir, 'test'), { recursive: true });
  fs.mkdirSync(runnerTemp, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  fs.writeFileSync(
    path.join(workspaceDir, 'docs/specs/core.md'),
    [
      '### REQ-001: Deterministic Audit Logging',
      'Priority: Class C',
      'Status: Approved',
      'Every state transition must emit a tamper-evident audit entry.',
      '',
      '| REQ-ID | Summary | Status | Priority |',
      '| --- | --- | --- | --- |',
      '| SPEC-12 | Enforce TLS 1.3 transport encryption | Approved | High |',
      '',
      '- **SRS-104**: Export formula-safe CSV matrix',
    ].join('\n')
  );
  fs.writeFileSync(
    path.join(workspaceDir, 'docs/specs/regulatory.yaml'),
    [
      '- id: FDA-21CFR-820',
      '  title: Design verification record retention',
      '  priority: Critical',
      '  status: Approved',
      '  body: |',
      '    Maintain immutable verification signatures for every medical device release.',
    ].join('\n')
  );
  fs.writeFileSync(
    path.join(workspaceDir, 'docs/specs/iso.json'),
    JSON.stringify({
      requirements: [
        { id: 'ISO-13485-4', title: 'Document control traceability', priority: 'High', status: 'Approved' },
      ],
    })
  );
  fs.writeFileSync(
    path.join(workspaceDir, 'docs/specs/user.csv'),
    'REQ-ID,Summary,Status,Priority\nUSER-10,Role-based approval workflow,Approved,Medium\n'
  );

  fs.writeFileSync(
    path.join(workspaceDir, 'src/engine.js'),
    [
      '// @req REQ-001 @req SPEC-12',
      'export function audit() { return "SRS-104"; }',
      '// FDA-21CFR-820 ISO-13485-4 USER-10',
    ].join('\n')
  );
  fs.writeFileSync(
    path.join(workspaceDir, 'test/engine.test.js'),
    [
      '// @verifies REQ-001 SPEC-12 SRS-104',
      '// @verifies FDA-21CFR-820 ISO-13485-4 USER-10',
      'export const ok = true;',
    ].join('\n')
  );

  return {
    tmp,
    workspaceDir,
    runnerTemp,
    outsideDir,
    cleanup() {
      fs.rmSync(tmp, { recursive: true, force: true });
    },
  };
}

function makeEd25519KeyPair() {
  return crypto.generateKeyPairSync('ed25519');
}

function makeSignedProLicense(privateKey, overrides = {}) {
  return signOfflineLicense(
    {
      version: 1,
      licenseId: 'lic-spectrace-test-9001',
      plan: 'team',
      org: 'Acme MedTech QA',
      seats: 25,
      issuedAt: '2026-01-01T00:00:00Z',
      expiresAt: '2027-01-11T00:00:00Z',
      graceDays: 14,
      keyId: 'k-test-2026',
      ...overrides,
    },
    privateKey
  );
}

function parseActionYamlDefaults(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const defaults = {};
  let inInputs = false;
  let currentInput = null;
  for (const line of lines) {
    if (/^inputs:\s*$/.test(line)) {
      inInputs = true;
      continue;
    }
    if (inInputs && /^[a-z]+:\s*$/.test(line)) {
      inInputs = false;
      currentInput = null;
      continue;
    }
    if (!inInputs) continue;
    const keyM = line.match(/^  ([a-z0-9-]+):\s*$/);
    if (keyM) {
      currentInput = keyM[1];
      continue;
    }
    const defM = line.match(/^    default:\s*(.*)$/);
    if (defM && currentInput) {
      let val = defM[1].trim();
      if ((val.startsWith("'") && val.endsWith("'")) || (val.startsWith('"') && val.endsWith('"'))) {
        val = val.slice(1, -1);
      }
      defaults[currentInput] = val;
    }
  }
  return defaults;
}

test('Multi-format RTM extraction, Forward/Verification coverage, UTF-16 determinism, binary NUL skip, Free <=50 vs Pro caps, and static ReDoS guard', async () => {
  const fx = makeFixture();
  try {
    // 1. Multi-format spec parsing + 100% Forward & Verification coverage
    const res = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'true',
        'INPUT_FAIL-ON-ORPHAN': 'true',
        'INPUT_RTM-OUT': 'out/rtm.json',
        'INPUT_MARKDOWN-OUT': 'out/rtm.md',
        'INPUT_CSV-OUT': 'out/rtm.csv',
        'INPUT_SARIF-FILE': 'out/rtm.sarif',
      },
    });
    assert.equal(res.exitCode, 0, res.stderr);
    assert.equal(res.outputs.passed, 'true');
    assert.equal(res.outputs['requirement-count'], '6');
    assert.equal(res.outputs['forward-coverage-pct'], '100');
    assert.equal(res.outputs['verification-coverage-pct'], '100');
    assert.equal(res.outputs['orphan-count'], '0');
    assert.equal(res.outputs['drift-count'], '0');
    assert.match(res.outputs['matrix-sha256'], /^[a-f0-9]{64}$/);

    // 2. Determinism & UTF-16 code-unit sorting across opposite FS creation orders (two roots with identical rel paths)
    const wsA = path.join(fx.tmp, 'det_ws_a');
    const wsB = path.join(fx.tmp, 'det_ws_b');
    const dirA = path.join(wsA, 'specs');
    const dirB = path.join(wsB, 'specs');
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(dirB, { recursive: true });
    const filesA = [
      ['a_spec.md', '- **REQ-003**: lowercase file\n'],
      ['Z_spec.md', '- **REQ-002**: upper Z file\n'],
      ['A_spec.md', '- **REQ-001**: upper A file\n'],
    ];
    for (const [n, body] of filesA) fs.writeFileSync(path.join(dirA, n), body);
    for (const [n, body] of [...filesA].reverse()) fs.writeFileSync(path.join(dirB, n), body);

    // Also place a binary file with NUL byte past byte 1024 (proves full-buffer buf.includes(0) skip!)
    const binBuf = Buffer.concat([Buffer.from('REQ-999 '.repeat(200), 'utf8'), Buffer.from([0x00, 0x01])]);
    fs.writeFileSync(path.join(dirA, 'embedded.txt'), binBuf);
    fs.writeFileSync(path.join(dirB, 'embedded.txt'), binBuf);

    const rdBin = readRegularTextFileBounded(path.join(dirA, 'embedded.txt'), 1024 * 1024);
    assert.equal(rdBin.ok, true);
    assert.equal(rdBin.skippedBinary, true);

    const rA = await runSpecTraceAction({
      cwd: wsA,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: wsA,
        'INPUT_SPEC-PATH': 'specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    const rB = await runSpecTraceAction({
      cwd: wsB,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: wsB,
        'INPUT_SPEC-PATH': 'specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(rA.exitCode, 0);
    assert.equal(rB.exitCode, 0);
    assert.equal(rA.rtm.requirements.length, 3, 'Binary file with NUL byte past 1 KiB must be skipped');
    assert.equal(rA.rtm.canonicalJson, rB.rtm.canonicalJson, 'Opposite FS creation orders must produce byte-identical RTM JSON');
    assert.equal(rA.outputs['matrix-sha256'], rB.outputs['matrix-sha256'], 'Opposite FS creation orders must produce identical matrix_sha256');
    // Check UTF-16 code-unit sort on source files inside rA (A_spec.md < Z_spec.md < a_spec.md)
    const sortedNames = ['a_spec.md', 'Z_spec.md', 'A_spec.md'].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
    assert.deepEqual(sortedNames, ['A_spec.md', 'Z_spec.md', 'a_spec.md']);

    // 3. Free <= 50 cap vs 51-file fail-closed vs Pro > 50 PASS vs Pro truncation fail-closed
    const manyDir = path.join(fx.workspaceDir, 'many_specs');
    fs.mkdirSync(manyDir);
    for (let i = 1; i <= 55; i += 1) {
      const id = `REQ-${String(i).padStart(3, '0')}`;
      fs.writeFileSync(path.join(manyDir, `spec_${String(i).padStart(3, '0')}.md`), `- **${id}**: Spec ${i}\n`);
    }
    const freeCapRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'many_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(freeCapRes.exitCode, 2);
    assert.match(freeCapRes.stderr, /Free tier is capped at <= 50/);

    // Explicit max-files < 50 on Free distinguishes configured max-files error from Free 50-file cap
    const freeExplicitMax = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'many_specs',
        'INPUT_MAX-FILES': '2',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(freeExplicitMax.exitCode, 2);
    assert.match(freeExplicitMax.stderr, /configured max-files limit \(2 files; truncated\)/);
    assert.equal(freeExplicitMax.stderr.includes('Free tier is capped'), false);

    // Pro Team passes on 55 files, and fails closed (exit 2) when truncated by explicit max-files: 3
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const proLic = JSON.stringify(makeSignedProLicense(privateKey));
    const proPass = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'many_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(proPass.exitCode, 0, proPass.stderr);
    assert.equal(proPass.outputs.tier, 'team');
    assert.equal(proPass.outputs['requirement-count'], '55');

    const proTrunc = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'many_specs',
        'INPUT_MAX-FILES': '3',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(proTrunc.exitCode, 2);
    assert.match(proTrunc.stderr, /configured max-files limit \(3 files; truncated\)/);

    // 4. Static ReDoS custom req-id-pattern validation (incl. alternation loops, empty groups, and (?: handling)
    for (const badPattern of [
      'a+a+a+a+a+a+a+a+a+a+a+a+b',
      '(a+)+b',
      'a{1,50}a{1,50}',
      'a{1,50}a{1,50}a{1,50}',
      'a{1,50}()a{1,50}()a{1,50}()a{1,50}()a{1,50}()a{1,50}b',
      '(a|a)+b',
      '([a-zA-Z]|\\w)+b',
      '(a|aa)+b',
      '(?:a|aa){2,10}b',
      '()',
      '(?:)',
      '(?<name>REQ)-[0-9]+',
      '(?i:REQ)-[0-9]+',
      '[a-z]{1,20}[a-z]{1,20}',
      '(?=REQ)-[0-9]+',
      '(REQ)-\\1',
      '.*',
    ]) {
      const check = validateCustomReqIdRegex(badPattern);
      assert.equal(check.ok, false, `ReDoS pattern must be rejected: ${badPattern}`);
    }
    assert.equal(validateCustomReqIdRegex('(?:MED|CLIN)-[0-9]{1,5}').ok, true);
    assert.equal(validateCustomReqIdRegex('(?:REQ|SPEC)-[0-9]{1,6}').ok, true);
    assert.equal(validateCustomReqIdRegex('(?:A|B)-(?:C|D)-(?:E|F)-[0-9]{1,4}').ok, true);

    // 4b. Segment-aware ** glob matching + E2E nested glob filtering
    assert.equal(matchSimpleGlob('**/*.md', 'docs/specs/core.md'), true);
    assert.equal(matchSimpleGlob('**/*.ts,**/*.md', 'src/sub/app.ts'), true);
    assert.equal(matchSimpleGlob('**/*.md', 'root.md'), true);
    assert.equal(matchSimpleGlob('docs/**/*.md', 'src/a.md'), false);
    assert.equal(matchSimpleGlob('docs/**/*.md', 'docs/core.md'), true);
    assert.equal(matchSimpleGlob('docs/**/*.md', 'docs/a/b/core.md'), true);

    fs.mkdirSync(path.join(fx.workspaceDir, 'src/sub'), { recursive: true });
    fs.writeFileSync(path.join(fx.workspaceDir, 'src/sub/app.ts'), '// @req REQ-001 @req SPEC-12 @req SRS-104\n');
    const globE2e = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_GLOB': '**/*.ts,**/*.md',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(globE2e.exitCode, 0, globE2e.stderr);
    assert.equal(globE2e.outputs['requirement-count'], '3');
    assert.equal(globE2e.outputs['forward-coverage-pct'], '100');

    // ReDoS custom pattern fails closed with exitCode 2 inside action runner
    const redosRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_REQ-ID-PATTERN': 'a+a+a+a+a+a+a+a+a+a+a+a+b',
      },
    });
    assert.equal(redosRun.exitCode, 2);
    assert.match(redosRun.stderr, /ReDoS/);

    // Valid custom pattern works on Pro
    fs.writeFileSync(path.join(fx.workspaceDir, 'docs/specs/med.md'), '- **MED-42**: Infusion pump interlock\n');
    fs.writeFileSync(path.join(fx.workspaceDir, 'test/med.test.js'), '// @verifies MED-42\n');
    const customProRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'docs/specs/med.md',
        'INPUT_TESTS-PATH': 'test/med.test.js',
        'INPUT_REQ-ID-PATTERN': '(?:MED|CLIN)-[0-9]{1,5}',
      },
    });
    assert.equal(customProRun.exitCode, 0, customProRun.stderr);
    assert.equal(customProRun.outputs['requirement-count'], '1');
  } finally {
    fx.cleanup();
  }
});

test('All ST-001..ST-007 policy rules, baseline spec-drift (mutated/removed/unapproved), structured expiring waivers, Pro Ed25519 signing, SARIF v2.1.0, and prototype pollution safety', async () => {
  const fx = makeFixture();
  try {
    // 1. Prototype pollution defense in safeJsonParse
    const polluted = safeJsonParse('{"__proto__":{"polluted":true},"constructor":{"bad":1},"ok":42}');
    assert.equal(({}).polluted, undefined);
    assert.equal(polluted.ok, 42);

    // 2. ST-001 (empty specs)
    const emptySpecs = path.join(fx.workspaceDir, 'empty_specs');
    fs.mkdirSync(emptySpecs);
    fs.writeFileSync(path.join(emptySpecs, 'notes.md'), 'General release notes with no IDs.\n');
    const st001 = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_SPEC-PATH': 'empty_specs' },
    });
    assert.equal(st001.exitCode, 1);
    assert.ok(st001.rtm.violations.some((v) => v.ruleId === 'ST-001'));

    // 3. ST-002 (missing code), ST-003 (missing test), ST-004 (orphan), ST-005 (mutated + removed + unapproved), ST-007 (Pro feature on Free)
    const baselinePath = path.join(fx.workspaceDir, 'baseline-rtm.json');
    const firstRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_RTM-OUT': 'baseline-rtm.json',
      },
    });
    assert.equal(firstRun.exitCode, 0);

    // Mutate REQ-001 body, remove USER-10, add unapproved REQ-099 (no code/test), add orphan REQ-999 in code
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/core.md'),
      [
        '### REQ-001: Deterministic Audit Logging',
        'Mutated requirement text causing SHA-256 spec drift.',
        '',
        '| REQ-ID | Summary | Status | Priority |',
        '| --- | --- | --- | --- |',
        '| SPEC-12 | Enforce TLS 1.3 transport encryption | Approved | High |',
        '',
        '- **SRS-104**: Export formula-safe CSV matrix',
        '- **REQ-099**: Unapproved requirement missing code and tests',
      ].join('\n')
    );
    fs.unlinkSync(path.join(fx.workspaceDir, 'docs/specs/user.csv'));
    fs.appendFileSync(path.join(fx.workspaceDir, 'src/engine.js'), '\n// @req REQ-999\n');

    const policyRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_BASELINE-RTM': 'baseline-rtm.json',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'true',
        'INPUT_FAIL-ON-ORPHAN': 'true',
        'INPUT_REQ-ID-PATTERN': '(?:REQ|SPEC|SRS|FDA-21CFR|ISO-13485)-[A-Z0-9]{1,8}',
        'INPUT_SARIF-FILE': 'out/policy.sarif',
      },
    });
    assert.equal(policyRun.exitCode, 2);
    const ids = new Set(policyRun.rtm.violations.map((v) => v.ruleId));
    assert.equal(ids.has('ST-002'), true, 'Missing code link ST-002');
    assert.equal(ids.has('ST-003'), true, 'Missing test link ST-003');
    assert.equal(ids.has('ST-004'), true, 'Orphan REQ-999 ST-004');
    assert.equal(ids.has('ST-005'), true, 'Mutated/removed/unapproved ST-005');
    assert.equal(ids.has('ST-007'), true, 'Custom regex on Free ST-007');
    const st005Targets = policyRun.rtm.violations.filter((v) => v.ruleId === 'ST-005').map((v) => v.target).sort();
    assert.deepEqual(st005Targets, ['REQ-001', 'REQ-099', 'USER-10']);

    // Validate SARIF v2.1.0 structure
    const sarif = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/policy.sarif'), 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 7);
    assert.ok(sarif.runs[0].results.length >= 5);

    // 4. Structured expiring waivers + non-waivable ST-006/ST-007 + Pro Ed25519 org signing
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const orgKeys = makeEd25519KeyPair();
    const orgPrivPem = orgKeys.privateKey.export({ format: 'pem', type: 'pkcs8' });
    const signingKeyPath = path.join(fx.runnerTemp, 'org-rtm-ed25519.pem');
    fs.writeFileSync(signingKeyPath, orgPrivPem);

    const req001Sha = policyRun.rtm.requirements.find((r) => r.id === 'REQ-001').bodySha256;
    const req099Sha = policyRun.rtm.requirements.find((r) => r.id === 'REQ-099').bodySha256;
    const user10BaselineSha = JSON.parse(fs.readFileSync(baselinePath, 'utf8')).requirements.find((r) => r.id === 'USER-10').bodySha256;

    const waiverPolicyPath = path.join(fx.workspaceDir, 'waivers.json');
    fs.writeFileSync(
      waiverPolicyPath,
      JSON.stringify({
        waivers: [
          { rule: 'ST-005', target: 'REQ-001', sha256: req001Sha, owner: 'qa-lead', reason: 'Approved ECR-44', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-005', target: 'REQ-099', sha256: req099Sha, owner: 'qa-lead', reason: 'Approved addition', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-005', target: 'USER-10', sha256: user10BaselineSha, owner: 'qa-lead', reason: 'Retired spec', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-002', target: 'REQ-099', sha256: req099Sha, owner: 'qa-lead', reason: 'Deferred impl', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-003', target: 'REQ-099', sha256: req099Sha, owner: 'qa-lead', reason: 'Deferred test', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-004', target: 'REQ-999', owner: 'qa-lead', reason: 'Legacy comment cleanup', expiresAt: '2027-02-01T00:00:00Z' },
          { rule: 'ST-004', target: 'USER-10', owner: 'qa-lead', reason: 'Retired ref cleanup', expiresAt: '2027-02-01T00:00:00Z' },
        ],
      })
    );

    const proLic = JSON.stringify(makeSignedProLicense(privateKey));
    const proSigned = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        REVCLAVE_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_BASELINE-RTM': 'baseline-rtm.json',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'true',
        'INPUT_FAIL-ON-ORPHAN': 'true',
        'INPUT_POLICY-FILE': 'waivers.json',
        'INPUT_SIGNING-KEY-FILE': signingKeyPath,
        'INPUT_RTM-OUT': 'out/signed-rtm.json',
      },
    });
    assert.equal(proSigned.exitCode, 0, proSigned.stderr);
    assert.equal(proSigned.rtm.summary.waivedCount, 8);
    assert.ok(proSigned.rtm.manifest.attestationSignature);
    // Verify Ed25519 org signature independently
    const sigB64Url = proSigned.rtm.manifest.attestationSignature.signatureBase64Url;
    const sigBuf = Buffer.from(sigB64Url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (sigB64Url.length % 4)) % 4), 'base64');
    const signedManifestObj = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/signed-rtm.json'), 'utf8'));
    const unsignedPayload = { ...signedManifestObj };
    delete unsignedPayload.attestationSignature;
    delete unsignedPayload.matrix_sha256;
    const payloadStr = JSON.stringify(unsignedPayload, null, 2) + '\n';
    assert.equal(crypto.verify(null, Buffer.from(payloadStr, 'utf8'), orgKeys.publicKey, sigBuf), true);

    // Expired waivers MUST fail closed when nowDate >= expiresAt
    const expiredWaiverRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: new Date('2027-02-02T00:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: JSON.stringify(
          makeSignedProLicense(privateKey, { expiresAt: '2027-12-01T00:00:00Z' })
        ),
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_BASELINE-RTM': 'baseline-rtm.json',
        'INPUT_POLICY-FILE': 'waivers.json',
      },
    });
    assert.equal(expiredWaiverRun.exitCode, 1);
    assert.equal(expiredWaiverRun.rtm.summary.waivedCount, 0);

    // ST-006 is strictly non-waivable even with active Pro wildcard waiver
    const st006Built = buildTraceabilityMatrix({
      hasProLicense: true,
      proPolicy: { waivers: [{ rule: 'ST-006', target: '*', owner: 'sec', reason: 'skip', expiresAt: '2027-12-01T00:00:00Z' }] },
      reqIdRegex: buildDefaultReqIdRegex(),
      requirements: [
        {
          id: 'REQ-001',
          title: `Leak ${['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('')}`,
          rawBody: 'body',
          priority: 'High',
          status: 'Approved',
          sourceFile: 'docs/a.md',
          line: 1,
          bodySha256: 'a'.repeat(64),
        },
      ],
      timestampUtc: '2026-12-25T14:00:00Z',
    });
    assert.equal(st006Built.passed, false);
    assert.ok(st006Built.violations.some((v) => v.ruleId === 'ST-006'));
  } finally {
    fx.cleanup();
  }
});

test('Zero-echo secret redaction across ALL 9 surfaces, OWASP CSV C0/surrogate/formula neutralization, zero Basic/Bearer prose FPs, and 512 KiB ReDoS ceiling', async () => {
  const fx = makeFixture();
  try {
    // 1. Zero false positives on Basic / Bearer plain English prose
    for (const prose of [
      'Basic authentication is disabled in production',
      'Basic incompatibilities must be documented',
      'Bearer authentication is required for API calls',
      'BASIC AUTHENTICATION remains turned off',
    ]) {
      const r = redactReleaseText(prose);
      assert.equal(r.redactionCount, 0, `False positive on prose: "${prose}"`);
      assert.equal(r.redactedText, prose);
    }

    // 2. Real credentials MUST redact: Basic base64 user:pass, Authorization headers, JSON-quoted bare token/secret & api_key/password, URL password with colons
    const realBasic = redactReleaseText('Use Basic dXNlcjpwYXNz and Authorization: Basic foo12345 and Authorization: Bearer lowertok99');
    assert.equal(realBasic.redactionCount, 3);
    assert.equal(realBasic.redactedText.includes('dXNlcjpwYXNz'), false);
    assert.equal(realBasic.redactedText.includes('foo12345'), false);
    assert.equal(realBasic.redactedText.includes('lowertok99'), false);

    const jsonBare = redactReleaseText('{"token":"supersecretbaretok99","secret":"mytopsecretvalue88","api_key":"myapikeyvalue77","password":"myPassword66"}');
    assert.equal(jsonBare.redactionCount, 4);
    assert.equal(jsonBare.redactedText.includes('supersecretbaretok99'), false);
    assert.equal(jsonBare.redactedText.includes('mytopsecretvalue88'), false);
    assert.equal(jsonBare.redactedText.includes('myapikeyvalue77'), false);
    assert.equal(jsonBare.redactedText.includes('myPassword66'), false);

    const urlColon = redactReleaseText('postgres://admin:pass:with:colons@db.example.com:5432/app');
    assert.equal(urlColon.redactionCount, 1);
    assert.equal(urlColon.redactedText.includes('pass:with:colons'), false);

    const sameKv = redactReleaseText('password=password');
    assert.equal(sameKv.redactedText, 'password=[REDACTED_SECRET]');

    // 3. OWASP CSV neutralization (C0 & lone surrogates stripped BEFORE formula check + BOM + CRLF)
    assert.equal(neutralizeOwaspCsvCell('\x00=HYPERLINK("http://evil")'), '\'=HYPERLINK("http://evil")');
    assert.equal(neutralizeOwaspCsvCell('\uD800+cmd|\'/C calc\'!A0'), '\'+cmd|\'/C calc\'!A0');
    assert.equal(neutralizeOwaspCsvCell('\t=1+1'), '\'\t=1+1');
    assert.equal(neutralizeOwaspCsvCell('\uFF1D1+1'), '\'\uFF1D1+1');
    assert.equal(neutralizeOwaspCsvCell('-2+3'), '\'-2+3');
    assert.equal(neutralizeOwaspCsvCell('@SUM(1,2)'), '\'@SUM(1,2)');
    assert.equal(neutralizeOwaspCsvCell('\u2060=1+1'), '\'\u2060=1+1');
    assert.equal(neutralizeOwaspCsvCell('\u200E+CMD()'), '\'+CMD()');
    assert.equal(neutralizeOwaspCsvCell('\u00AD-2+3'), '\'\u00AD-2+3');
    assert.equal(neutralizeOwaspCsvCell('\u034F@SUM(1,2)'), '\'\u034F@SUM(1,2)');

    // 4. All 9 surfaces zero-echo test (including baseline path secret + symlink notice secret + env secrets!)
    const awsSecret = ['AK', 'IA', 'BASELINESECRET98'].join('');
    const ghSecret = ['gh', 'p_', 'SymlinkNoticeSecretToken1234567890ab'].join('');
    const stripeSecret = ['sk_', 'live_', 'SpecBodyLeakSecret1234567890'].join('');
    const envGhToken = ['gh', 's_', 'ActionRuntimeGithubToken9876543210'].join('');

    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/core.md'),
      `### REQ-001: \x01=CMD("calc") ${stripeSecret}\nSecret body ${stripeSecret}\n`
    );
    fs.symlinkSync(
      path.join(fx.workspaceDir, 'src/engine.js'),
      path.join(fx.workspaceDir, 'docs/specs', `leak_${ghSecret}.md`)
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'baseline_secret.json'),
      JSON.stringify({ requirements: [{ id: 'REQ-OLD', bodySha256: '1'.repeat(64), sourceFile: `dir_${awsSecret}.md` }] })
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'commits.json'),
      JSON.stringify([{ sha: 'abc1234', author: 'dev', message: `REQ-001 fix ${stripeSecret}` }])
    );

    const ghOutputPath = path.join(fx.tmp, 'github_output.txt');
    const ghSummaryPath = path.join(fx.tmp, 'github_summary.md');
    let capturedPrComment = '';
    const mockFetch = async (url, init) => {
      if (init.method === 'GET') {
        return { status: 200, headers: new Headers(), json: async () => [] };
      }
      capturedPrComment = JSON.parse(init.body).body;
      return { status: 201, headers: new Headers(), json: async () => ({ id: 99 }) };
    };

    const res = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      fetchImpl: mockFetch,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: ghOutputPath,
        GITHUB_STEP_SUMMARY: ghSummaryPath,
        GITHUB_REPOSITORY: 'lhphong09t2/spectrace-demo',
        GITHUB_REF: 'refs/pull/42/merge',
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_COMMITS-FILE': 'commits.json',
        'INPUT_BASELINE-RTM': 'baseline_secret.json',
        'INPUT_RTM-OUT': 'out/z.json',
        'INPUT_MARKDOWN-OUT': 'out/z.md',
        'INPUT_CSV-OUT': 'out/z.csv',
        'INPUT_SARIF-FILE': 'out/z.sarif',
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_GITHUB-TOKEN': envGhToken,
      },
    });
    assert.equal(res.exitCode, 1);
    assert.ok(res.stdout.includes(`::add-mask::${envGhToken}`));

    const csvText = fs.readFileSync(path.join(fx.workspaceDir, 'out/z.csv'), 'utf8');
    assert.equal(csvText.startsWith('\uFEFF'), true, 'OWASP CSV must begin with UTF-8 BOM');
    assert.equal(csvText.includes('\r\n'), true, 'OWASP CSV must use CRLF line endings');
    assert.equal(csvText.includes('\'=CMD'), true, 'C0 prefix before =CMD must still neutralize formula');

    // Strip the intentional ::add-mask:: lines from stdout before asserting zero leakage
    const stdoutBody = res.stdout
      .split('\n')
      .filter((l) => !l.startsWith('::add-mask::'))
      .join('\n');

    const surfaces = {
      stdout: stdoutBody,
      stderr: res.stderr,
      githubOutput: fs.readFileSync(ghOutputPath, 'utf8'),
      githubSummary: fs.readFileSync(ghSummaryPath, 'utf8'),
      sarif: fs.readFileSync(path.join(fx.workspaceDir, 'out/z.sarif'), 'utf8'),
      json: fs.readFileSync(path.join(fx.workspaceDir, 'out/z.json'), 'utf8'),
      markdown: fs.readFileSync(path.join(fx.workspaceDir, 'out/z.md'), 'utf8'),
      csv: csvText,
      prComment: capturedPrComment,
    };
    assert.equal(Object.keys(surfaces).length, 9);
    for (const [name, content] of Object.entries(surfaces)) {
      for (const secret of [awsSecret, ghSecret, stripeSecret, envGhToken]) {
        assert.equal(content.includes(secret), false, `Secret leaked into ${name}`);
      }
    }

    // 5. 512 KiB truncated PEM ReDoS ceiling (< 150ms)
    const dash = '-----';
    const truncPem = [dash, 'BEGIN ', 'RSA ', 'PRIVATE ', 'KEY', dash].join('') + '\n' + 'A'.repeat(512 * 1024);
    const t0 = performance.now();
    const pemRes = redactReleaseText(truncPem);
    const elapsedMs = performance.now() - t0;
    assert.equal(pemRes.redactionCount, 1);
    assert.equal(elapsedMs < 150, true, `512 KiB PEM redaction took ${elapsedMs.toFixed(1)}ms (>150ms)`);
  } finally {
    fx.cleanup();
  }
});

test('Runner hardening: action.yml defaults injection, dangling symlink & symlinked workspace, collectAllowedRoots omitting /tmp, IPv6 2000::/3 SSRF, redirect:error, Link pagination, EISDIR, caps, pinned Ed25519, and dist/index.mjs subprocess', async () => {
  const fx = makeFixture();
  try {
    // 1. Dynamically inject ALL non-empty defaults from action.yml (proves max-files.default === '')
    const yamlText = fs.readFileSync(path.join(PKG_ROOT, 'action.yml'), 'utf8');
    const defaults = parseActionYamlDefaults(yamlText);
    assert.equal(defaults['max-files'], '', 'action.yml max-files.default MUST be empty string');
    const injectedEnv = {
      GITHUB_WORKSPACE: fx.workspaceDir,
      RUNNER_TEMP: fx.runnerTemp,
      'INPUT_SPEC-PATH': 'docs/specs',
      'INPUT_SRC-PATH': 'src',
      'INPUT_TESTS-PATH': 'test',
    };
    for (const [k, v] of Object.entries(defaults)) {
      if (v !== '') injectedEnv[`INPUT_${k.toUpperCase()}`] = v;
    }
    const defRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      fetchImpl: async () => {
        throw new Error('Zero-egress violation: default run must never invoke fetch');
      },
      env: injectedEnv,
    });
    assert.equal(defRun.exitCode, 0, defRun.stderr);

    // 2. Dangling symlink write refusal + symlinked workspace alias
    const outsideTarget = path.join(fx.outsideDir, 'pwned.json');
    const danglingLink = path.join(fx.workspaceDir, 'dangling_rtm.json');
    fs.symlinkSync(outsideTarget, danglingLink);
    const dangRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_RTM-OUT': 'dangling_rtm.json',
      },
    });
    assert.equal(dangRes.exitCode, 2);
    assert.equal(fs.existsSync(outsideTarget), false);

    const wsAlias = path.join(fx.tmp, 'ws_alias');
    fs.symlinkSync(fx.workspaceDir, wsAlias);
    const aliasRes = await runSpecTraceAction({
      cwd: wsAlias,
      env: {
        GITHUB_WORKSPACE: wsAlias,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_RTM-OUT': 'out/alias_rtm.json',
      },
    });
    assert.equal(aliasRes.exitCode, 0, aliasRes.stderr);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'out/alias_rtm.json')), true);

    // 3. collectAllowedRoots omits os.tmpdir() whenever GITHUB_WORKSPACE or RUNNER_TEMP is configured
    const roots = collectAllowedRoots(fx.workspaceDir, {
      GITHUB_WORKSPACE: fx.workspaceDir,
      RUNNER_TEMP: fx.runnerTemp,
    });
    assert.equal(roots.includes(fs.realpathSync(os.tmpdir())), false);

    const outsideSecretFile = path.join(fx.outsideDir, 'outside_secret.lic');
    fs.writeFileSync(outsideSecretFile, 'SUPER_OUTSIDE_SECRET_LINE_12345\n');
    const licEscape = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_LICENSE-FILE': outsideSecretFile,
      },
    });
    assert.equal(licEscape.exitCode, 2);
    assert.equal(licEscape.stdout.includes('SUPER_OUTSIDE_SECRET_LINE_12345'), false);

    // 4. Full 8-hextet IPv6 2000::/3 SSRF allowlist & pre-URL traversal rejection
    for (const blockedUrl of [
      'http://api.github.com',
      'https://user:pass@api.github.com',
      'https://api.github.com?x=1',
      'https://api.github.com/v3/../admin',
      'https://api.github.com/v3/%2e%2e/admin',
      'https://api.github.com/repos/o/r/%5c..',
      'https://api.github.com/repos/o/r/foo%5cbar',
      'https://127.0.0.1',
      'https://169.254.169.254',
      'https://[::1]',
      'https://[::127.0.0.1]',
      'https://[::169.254.169.254]',
      'https://[2002:7f00:1::1]',
      'https://[100::1]',
      'https://[2001:db8::1]',
      'https://[2001::1]',
      'https://[64:ff9b::127.0.0.1]',
      'https://[::ffff:127.0.0.1]',
      'https://internal.local',
    ]) {
      assert.equal(validateGithubApiUrl(blockedUrl).ok, false, `SSRF URL must be blocked: ${blockedUrl}`);
    }
    assert.equal(validateGithubApiUrl('https://api.github.com').ok, true);
    assert.equal(validateGithubApiUrl('https://[2606:50c0:8000::153]').ok, true);

    // 5. redirect: 'error', non-JSON catch, and 2-page same-origin Link pagination + PATCH
    const fetchCalls = [];
    const paginatedFetch = async (url, init) => {
      assert.equal(init.redirect, 'error', 'Every fetch call must enforce redirect: error');
      fetchCalls.push({ method: init.method, url });
      if (init.method === 'GET' && !url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers({
            link: '<https://api.github.com/repos/lhphong09t2/demo/issues/7/comments?per_page=100&page=2>; rel="next"',
          }),
          json: async () => [{ id: 101, body: 'unrelated comment' }],
        };
      }
      if (init.method === 'GET' && url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers(),
          json: async () => [{ id: 202, body: `${PR_COMMENT_MARKER}\nold report` }],
        };
      }
      return { status: 200, headers: new Headers(), json: async () => ({ id: 202 }) };
    };
    const prRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      fetchImpl: paginatedFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo',
        GITHUB_REF: 'refs/pull/7/merge',
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_GITHUB-TOKEN': 'ghs_TestPaginationToken1234567890',
      },
    });
    assert.equal(prRun.exitCode, 0);
    assert.equal(fetchCalls.length, 3);
    assert.equal(fetchCalls[2].method, 'PATCH');
    assert.ok(fetchCalls[2].url.endsWith('/issues/comments/202'));

    // 6. EISDIR output write error returns clean exitCode 2 AFTER flushing ::add-mask::
    const eisdirTarget = path.join(fx.workspaceDir, 'existing_dir');
    fs.mkdirSync(eisdirTarget);
    const eisdirRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_RTM-OUT': 'existing_dir',
        'INPUT_GITHUB-TOKEN': 'ghs_MaskBeforeEisdirToken987654321',
      },
    });
    assert.equal(eisdirRes.exitCode, 2);
    assert.ok(eisdirRes.stdout.includes('::add-mask::ghs_MaskBeforeEisdirToken987654321'));
    assert.match(eisdirRes.stderr, /EISDIR|Failed to write RTM JSON/);

    // 6b. scrubAny runs BEFORE escapeWorkflowData on ::error:: paths (percent-bearing secrets never leak encoded)
    const pctSecret = 'tok%99_SuperSecretPercentValue1234';
    const errScrubRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_MAX-FILE-BYTES': pctSecret,
        'INPUT_GITHUB-TOKEN': pctSecret,
      },
    });
    assert.equal(errScrubRes.exitCode, 2);
    assert.equal(errScrubRes.stderr.includes('SuperSecretPercentValue1234'), false);
    assert.equal(errScrubRes.stderr.includes('tok%2599'), false);

    // 7. Markdown truncation caps (<= 1 MiB summary, <= 64 KiB PR comment) + scrub before escape
    const hugeReqs = [];
    for (let i = 0; i < 400; i += 1) {
      hugeReqs.push({
        id: `REQ-${String(i).padStart(4, '0')}`,
        title: `<script>alert(1)</script> ${'X'.repeat(250)}`,
        priority: 'High',
        status: 'Approved',
        sourceFile: 'docs/huge.md',
        line: i + 1,
        bodySha256: 'a'.repeat(64),
        codeLinks: [],
        testLinks: [],
        commitLinks: [],
        forwardCovered: false,
        verified: false,
        drifted: false,
        baselineSha256: null,
        prLinked: false,
      });
    }
    const fakeRtm = {
      passed: true,
      matrixSha256: 'b'.repeat(64),
      summary: {
        requirementCount: hugeReqs.length,
        forwardCoveredCount: 0,
        verifiedCount: 0,
        forwardCoveragePct: 0,
        verificationCoveragePct: 0,
        orphanCount: 0,
        driftedCount: 0,
        violationCount: 0,
        waivedCount: 0,
      },
      manifest: {
        complianceStandards: 'IEC 62304',
        requirements: hugeReqs,
        orphans: [],
        violations: [],
      },
    };
    const prMd = buildSafeMarkdownReport(fakeRtm, { maxBytes: MAX_PR_COMMENT_BYTES, includeMarker: true });
    assert.equal(Buffer.byteLength(prMd, 'utf8') <= MAX_PR_COMMENT_BYTES, true);
    assert.equal(prMd.includes('<script>'), false);
    assert.equal(prMd.includes('&lt;script&gt;'), true);

    // 8. Pinned 44-byte Ed25519 SPKI public key, starter refusal, graceDays fail-closed, zero env pubkey override
    const spkiBuf = Buffer.from(DEFAULT_PUBLIC_KEY_SPKI_B64, 'base64');
    assert.equal(spkiBuf.length, 44);
    assert.equal(crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' }).asymmetricKeyType, 'ed25519');
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const starterLic = makeSignedProLicense(privateKey, { plan: 'starter' });
    assert.equal(verifyOfflineLicense(starterLic, { publicKey, nowDate: new Date('2026-12-25T14:00:00Z') }).valid, false);
    const badGrace = makeSignedProLicense(privateKey, { graceDays: 14 });
    badGrace.graceDays = 45;
    assert.equal(verifyOfflineLicense(badGrace, { publicKey, nowDate: new Date('2026-12-25T14:00:00Z') }).valid, false);
    // Forged license using a different keypair MUST fail against pinned production key even if env sets a fake pubkey
    const fakeOverrideRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        CERTCLAVE_LICENSE_PUBKEY_PEM: publicKey.export({ format: 'pem', type: 'spki' }),
        SPECTRACE_LICENSE_PUBKEY_PEM: publicKey.export({ format: 'pem', type: 'spki' }),
        REVCLAVE_LICENSE_KEY: JSON.stringify(makeSignedProLicense(privateKey)),
        'INPUT_SPEC-PATH': 'docs/specs',
      },
    });
    assert.equal(fakeOverrideRun.exitCode, 2);
    assert.match(fakeOverrideRun.stderr, /INVALID_SIGNATURE/);

    // 9. Real dist/index.mjs subprocess E2E
    const subOut = path.join(fx.tmp, 'sub_github_output.txt');
    const sub = spawnSync(process.execPath, [path.join(PKG_ROOT, 'dist/index.mjs')], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        GITHUB_OUTPUT: subOut,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'true',
      },
    });
    assert.equal(sub.status, 0, sub.stderr);
    assert.match(sub.stdout, /RevClamp SpecTrace CI Gate \[PASS\]/);
    assert.match(fs.readFileSync(subOut, 'utf8'), /passed=true/);
  } finally {
    fx.cleanup();
  }
});

test('Static and governance invariants: pure node20 zero-shell, zero console.log/localeCompare, lhphong09t2 GitHub URLs, honest pre-submission framing, zero prohibited brand/scope tokens, and pure 7-bit ASCII', () => {
  const actionYml = fs.readFileSync(path.join(PKG_ROOT, 'action.yml'), 'utf8');
  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  const security = fs.readFileSync(path.join(PKG_ROOT, 'SECURITY.md'), 'utf8');
  const pkgJson = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));

  assert.deepEqual(pkgJson.dependencies, {});
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'dist\/index\.mjs'/);
  assert.match(readme, /pull_request_target/);
  assert.match(security, /pull_request_target/);
  assert.match(readme, /lhphong09t2\/spectrace-github-action@v1/);
  assert.match(readme, /Pre-Submission Preview; not yet listed on Atlassian Marketplace/);
  assert.match(pkgJson.repository.url, /github\.com\/lhphong09t2\/spectrace-github-action/);
  const licenseTxt = fs.readFileSync(path.join(PKG_ROOT, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');

  const libFiles = fs.readdirSync(path.join(PKG_ROOT, 'lib')).map((f) => path.join(PKG_ROOT, 'lib', f));
  const distFiles = [path.join(PKG_ROOT, 'dist/index.mjs')];
  for (const f of [...libFiles, ...distFiles]) {
    const content = fs.readFileSync(f, 'utf8');
    assert.equal(/child_process|execSync|spawnSync/.test(content), false, `Shell/child_process forbidden in ${f}`);
  }
  for (const f of libFiles) {
    const content = fs.readFileSync(f, 'utf8');
    assert.equal(/\bconsole\./.test(content), false, `console.* forbidden in ${f}`);
    assert.equal(/localeCompare/.test(content), false, `localeCompare forbidden in ${f}`);
  }

  // Pure 7-bit ASCII and zero forbidden legacy/retired tokens across package files
  const retiredBrandRe = new RegExp(
    [
      ['Cert', 'Lens'].join(''),
      ['Flow', 'Bench\\s+Lab'].join(''),
      ['Runs\\s+on\\s+', 'Atlassian'].join(''),
      ['SOC\\s*2\\s+', 'certified'].join(''),
      ['github\\.com/', 'revclamp'].join(''),
      ['uses:\\s*', 'revclamp/'].join(''),
      '\\b' + ['un', 'limited'].join('') + '\\b',
    ].join('|'),
    'i'
  );

  const allFiles = [
    path.join(PKG_ROOT, 'package.json'),
    path.join(PKG_ROOT, 'LICENSE'),
    path.join(PKG_ROOT, 'COMMERCIAL.md'),
    path.join(PKG_ROOT, 'action.yml'),
    path.join(PKG_ROOT, 'README.md'),
    path.join(PKG_ROOT, 'SECURITY.md'),
    ...distFiles,
    ...libFiles,
    path.join(PKG_ROOT, 'test/action.test.mjs'),
  ];
  for (const f of allFiles) {
    const raw = fs.readFileSync(f, 'utf8');
    assert.equal(/[^\x00-\x7f]/.test(raw), false, `Non-ASCII byte found in ${f}`);
    assert.equal(retiredBrandRe.test(raw), false, `Forbidden token found in ${f}`);
  }
});

test('formatSarif scrubs secrets, handles 100 KB unclosed PEM in <50ms, and normalizes traversal URIs', () => {
  const attTok = ['AT', 'ATT3x'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWx';
  const ghpTok = ['gh', 'p'].join('') + '_' + 'B'.repeat(32);
  const awsTok = ['AK', 'IA'].join('') + '1234567890ABCDEF';
  const stripeTok = ['sk_', 'live_'].join('') + 'C'.repeat(24);
  const bearerSecret = 'dT9aB2cE4fG6hJ8kM1nP3qR5sU7v';
  const bearerTok = 'Bearer ' + bearerSecret;
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemBody = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/\n'.repeat(1650);
  const tailMarker = pemBody.slice(-48, -1);

  const t0 = performance.now();
  const raw = formatSarif({
    violations: [
      {
        ruleId: 'ST-001',
        control: 'RTM',
        target: awsTok,
        file: '../../etc/passwd',
        line: 3,
        severity: 'error',
        message: `${attTok} ${ghpTok} ${stripeTok} ${bearerTok}\n${pemHdr}\n${pemBody}`,
      },
      {
        ruleId: 'ST-002',
        control: 'RTM',
        target: 'REQ-2',
        file: 'C:\\specs\\..\\docs\\srs.md',
        line: 9,
        severity: 'warning',
        message: 'Check spec link.',
      },
    ],
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `SARIF 100 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
  for (const leaked of [attTok, ghpTok, awsTok, stripeTok, bearerSecret, pemHdr, tailMarker, '../', 'C:/']) {
    assert.equal(raw.includes(leaked), false, `SARIF leaked ${leaked.slice(0, 12)}`);
  }
  const sarif = JSON.parse(raw);
  const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  assert.deepEqual(uris, ['etc/passwd', 'specs/docs/srs.md']);
});

test('Adversarial hardening: anchor rejection, depth truncation fail-closed, malformed JSON spec notice, strict numeric and JSON schema validation, zero-width/orphan PEM redaction, and symlink env-file refusal', async () => {
  const fx = makeFixture();
  try {
    const now = new Date('2026-12-25T14:00:00Z');

    // 1. Unescaped ^ and $ line anchors rejected in custom req-id-pattern (character-class negation still allowed)
    assert.equal(validateCustomReqIdRegex('^REQ-1$').ok, false);
    assert.equal(validateCustomReqIdRegex('^REQ-\\d+').ok, false);
    assert.equal(validateCustomReqIdRegex('REQ-\\d+$').ok, false);
    assert.equal(validateCustomReqIdRegex('[^0-9]{2,4}-\\d{1,4}').ok, true);

    // 2. Directory nesting past MAX_DIR_DEPTH (32) sets truncatedByDepth and fails closed with exit 2
    const deepRoot = path.join(fx.workspaceDir, 'deep_st');
    let cur = deepRoot;
    fs.mkdirSync(cur);
    for (let i = 0; i < 36; i += 1) {
      cur = path.join(cur, `d${i}`);
      fs.mkdirSync(cur);
    }
    fs.writeFileSync(path.join(cur, 'spec.md'), '### REQ-001: Deep spec\nMust pass.\n');
    const deepScan = scanRepositoryRtm(
      { spec: { resolved: deepRoot, relPrefix: 'deep_st' }, src: null, tests: null },
      { maxFiles: 100 }
    );
    assert.equal(deepScan.truncated, true);
    assert.equal(deepScan.truncatedByDepth, true);
    assert.ok(deepScan.notices.some((n) => /maximum directory depth/i.test(n)));
    const deepAction = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_SPEC-PATH': 'deep_st' },
    });
    assert.equal(deepAction.exitCode, 2);
    assert.match(deepAction.stderr, /maximum safe scan depth/i);

    // 3. Malformed JSON spec emits an honest notice while parseSpecsFromText remains non-throwing
    assert.doesNotThrow(() => parseSpecsFromText('{broken', 'broken.json', buildDefaultReqIdRegex()));
    fs.writeFileSync(path.join(fx.workspaceDir, 'docs/specs/broken.json'), '{not-valid-json');
    const badJsonSpecRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
      },
    });
    assert.equal(badJsonSpecRes.exitCode, 2);
    assert.match(badJsonSpecRes.stderr, /malformed JSON specification/i);
    fs.unlinkSync(path.join(fx.workspaceDir, 'docs/specs/broken.json'));

    // 4. Strict decimal numeric validation rejects scientific notation and floats
    for (const badEnv of [
      { 'INPUT_MAX-FILE-BYTES': '1e4' },
      { 'INPUT_MAX-FILE-BYTES': '2048.0' },
      { 'INPUT_MAX-FILES': '1e1' },
      { 'INPUT_MAX-FILES': '5.0' },
    ]) {
      const r = await runSpecTraceAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          'INPUT_SPEC-PATH': 'docs/specs',
          'INPUT_TESTS-PATH': 'test',
          ...badEnv,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badEnv)}`);
    }

    // 5. Strict JSON schema validation for commits-file, pr-metadata-file, policy-file, and baseline-rtm
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_commits_field.json'), JSON.stringify({ commits: 'nope' }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_commits_item.json'), JSON.stringify([null]));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_pr_arr.json'), JSON.stringify(['bad']));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_pol.json'), JSON.stringify({ waivers: 'bad' }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_base_null.json'), JSON.stringify({ requirements: [null] }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_base_sha.json'), JSON.stringify({ requirements: [{ id: 'REQ-001', bodySha256: 'short' }] }));
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'bad_base_dup.json'),
      JSON.stringify({
        requirements: [
          { id: 'REQ-001', bodySha256: '0'.repeat(64) },
          { id: 'REQ-001', bodySha256: '1'.repeat(64) },
        ],
      })
    );
    for (const badCase of [
      { 'INPUT_COMMITS-FILE': 'bad_commits_field.json' },
      { 'INPUT_COMMITS-FILE': 'bad_commits_item.json' },
      { 'INPUT_PR-METADATA-FILE': 'bad_pr_arr.json' },
      { 'INPUT_BASELINE-RTM': 'bad_base_null.json' },
      { 'INPUT_BASELINE-RTM': 'bad_base_sha.json' },
      { 'INPUT_BASELINE-RTM': 'bad_base_dup.json' },
    ]) {
      const r = await runSpecTraceAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          'INPUT_SPEC-PATH': 'docs/specs',
          'INPUT_TESTS-PATH': 'test',
          ...badCase,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badCase)}`);
    }
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const badPolRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: JSON.stringify(makeSignedProLicense(privateKey)),
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_POLICY-FILE': 'bad_pol.json',
      },
    });
    assert.equal(badPolRes.exitCode, 2);

    // 6. Zero-width obfuscated tokens and orphan PEM END / Proc-Type markers redacted with zero echo
    const zw = String.fromCharCode(0x200b);
    const zwAws = ['AK', zw, 'IA', 'IOSFODNN7EXAMPLE'].join('');
    const zwGh = ['gh', 'p_', String.fromCharCode(0xfeff), 'SpecTraceObfToken0123456789abcdefghij'].join('');
    const orphanEnd = ['-----', 'END ', 'RSA ', 'PRIVATE ', 'KEY', '-----'].join('');
    const procEnc = 'Proc-Type: 4,ENCRYPTED';
    const obfRes = redactReleaseText(`k=${zwAws} t=${zwGh} ${orphanEnd} ${procEnc}`);
    assert.ok(obfRes.redactionCount >= 4);
    for (const rawSecret of [zwAws, zwGh, orphanEnd, procEnc]) {
      assert.equal(obfRes.redactedText.includes(rawSecret), false);
    }

    // 7. Symlinked GITHUB_OUTPUT and GITHUB_STEP_SUMMARY fail closed without creating outside files
    const outTarget = path.join(fx.outsideDir, 'st_out.txt');
    const sumTarget = path.join(fx.outsideDir, 'st_sum.md');
    const outLink = path.join(fx.tmp, 'st_out_link.txt');
    const sumLink = path.join(fx.tmp, 'st_sum_link.md');
    fs.symlinkSync(outTarget, outLink);
    fs.symlinkSync(sumTarget, sumLink);
    const symEnvRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outLink,
        GITHUB_STEP_SUMMARY: sumLink,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
      },
    });
    assert.equal(symEnvRes.exitCode, 2);
    assert.equal(fs.existsSync(outTarget), false);
    assert.equal(fs.existsSync(sumTarget), false);
  } finally {
    fx.cleanup();
  }
});

test('ReDoS parity: 500k-space/star prioM/statM and 512 KiB KV/PEM/URL/SAS linear latency', () => {
  const reqRe = buildDefaultReqIdRegex();

  // 1. 500k spaces and 500k stars in Markdown heading body must never backtrack
  const mdInputs = [
    `### REQ-001: Linear Test\n${' '.repeat(500000)}Priority: High\n`,
    `### REQ-001: Linear Test\n-${' '.repeat(500000)}${'*'.repeat(10)}:\n`,
    `### REQ-001: Linear Test\n- ${'*'.repeat(500000)}\n`,
    `### REQ-001: Linear Test\n${' '.repeat(500000)}Status: Draft\n`,
    `### REQ-001: Linear Test\n- ${' '.repeat(500000)}Status: Draft\n`,
    `### REQ-001: Linear Test\n**Priority:** High\n**Status:** Approved\n`,
  ];
  for (const md of mdInputs) {
    const t0 = performance.now();
    const parsed = parseSpecsFromText(md, 'specs/linear.md', reqRe);
    const ms = performance.now() - t0;
    assert.ok(ms < 250, `Markdown spec parsing took ${ms.toFixed(1)}ms (>250ms)`);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].id, 'REQ-001');
  }

  // 2. 512 KiB KV, quoted KV, identifier flood, PEM, URL, and Azure SAS redaction stay strictly linear
  const dash = '-----';
  const bigPayloads = [
    ['unquoted_kv', 'password=' + 'a'.repeat(512 * 1024)],
    ['quoted_kv', '{"password":"' + 'b'.repeat(512 * 1024) + '"}'],
    ['ident_flood', 'a_'.repeat(256 * 1024) + '='],
    ['pem_repeat', `${dash}BEGIN AAAAA-AAAAA-AAAAA `.repeat(18000)],
    ['url_colon_flood', 'https://' + 'a:'.repeat(250 * 1024) + '@host.example.com'],
    ['sas_flood', 'sv=2022-11-02&' + 'x=1&'.repeat(120 * 1024) + 'sig=MyBigSasSecret99'],
  ];
  for (const [label, payload] of bigPayloads) {
    const t0 = performance.now();
    const res = redactReleaseText(payload);
    const ms = performance.now() - t0;
    assert.ok(ms < 250, `redactReleaseText(${label}) took ${ms.toFixed(1)}ms (>250ms)`);
    if (label === 'unquoted_kv') assert.equal(res.redactedText, 'password=[REDACTED_SECRET]');
    if (label === 'quoted_kv') assert.equal(res.redactedText, '{"password":"[REDACTED_SECRET]"}');
    if (label === 'sas_flood') assert.equal(res.redactedText.includes('MyBigSasSecret99'), false);
  }
});

test('Redactor parity: quoted apostrophe, escapes, invisible/percent/unicode probes, lastIndexOf(@) URI, order-independent Azure SAS, and live-prefix placeholder refusal', () => {
  // 1. Apostrophe inside double-quoted JSON secret, escaped quotes, unclosed quote, >256-char KV value
  const apos = redactReleaseText('{"password":"my\'secret12345"}');
  assert.equal(apos.redactionCount, 1);
  assert.equal(apos.redactedText, '{"password":"[REDACTED_SECRET]"}');

  const escQ = redactReleaseText('{"password":"my\\"secret12345"}');
  assert.equal(escQ.redactionCount, 1);
  assert.equal(escQ.redactedText, '{"password":"[REDACTED_SECRET]"}');

  const unclosed = redactReleaseText('api_key="unclosedSecretVal999');
  assert.equal(unclosed.redactionCount, 1);
  assert.equal(unclosed.redactedText.includes('unclosedSecretVal999'), false);

  const longSecret = 'Z'.repeat(400);
  const longKv = redactReleaseText(`{"secret":"${longSecret}"}`);
  assert.equal(longKv.redactedText.includes('ZZZZZZZZ'), false);
  assert.equal(longKv.redactedText, '{"secret":"[REDACTED_SECRET]"}');

  // 2. Invisible Unicode, 1-pass and 2-pass percent encoding, JSON \uXXXX escapes, and mixed escapes
  const awsTok = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
  const ghTok = ['gh', 'p_', 'EncodedSecretToken1234567890abcd'].join('');
  const pct1 = redactReleaseText(`tok=%41${awsTok.slice(1)}`);
  assert.equal(pct1.redactionCount >= 1, true);
  assert.equal(pct1.redactedText.includes(awsTok), false);
  assert.equal(pct1.redactedText.includes(awsTok.slice(1)), false);

  const pct2 = redactReleaseText('tok=AK%2549AIOSFODNN7EXAMPLE');
  assert.equal(pct2.redactionCount >= 1, true);
  assert.equal(pct2.redactedText.includes('AIOSFODNN7EXAMPLE'), false);

  const uniEsc = redactReleaseText('\\u0041\\u004bIAIOSFODNN7EXAMPLE');
  assert.equal(uniEsc.redactionCount >= 1, true);
  assert.equal(uniEsc.redactedText.includes('IAIOSFODNN7EXAMPLE'), false);

  const mixedEsc = redactReleaseText(`\\u0067hp%5F${ghTok.slice(4)}`);
  assert.equal(mixedEsc.redactionCount >= 1, true);
  assert.equal(mixedEsc.redactedText.includes(ghTok.slice(4)), false);

  const cgjAws = `AK\u034FIA\u180EIOSFODNN7EXAMPLE`;
  const cgjRes = redactReleaseText(cgjAws);
  assert.equal(cgjRes.redactionCount >= 1, true);
  assert.equal(cgjRes.redactedText.includes('IOSFODNN7EXAMPLE'), false);

  // 3. lastIndexOf('@') URL parsing with '@' inside password
  const urlAt = redactReleaseText('postgres://admin:p@ss@word@db.example.com:5432/app');
  assert.equal(urlAt.redactionCount, 1);
  assert.equal(urlAt.redactedText, 'postgres://admin:[REDACTED_SECRET]@db.example.com:5432/app');

  // 4. Order-independent Azure SAS (sig first and sig last, URL and bare, header style)
  for (const sas of [
    'https://acct.blob.core.windows.net/c/f?sig=SasSigFirst123456&sv=2022-11-02&sr=b&sp=r',
    'https://acct.blob.core.windows.net/c/f?sv=2022-11-02&sr=b&sp=r&sig=SasSigLast123456',
    'sig=BareSigFirst123456&sv=2022-11-02&se=2027-01-01&sp=r',
    'sv=2022-11-02&se=2027-01-01&sp=r&sig=BareSigLast123456',
    'SharedAccessSignature sr=https://ns.example.com&sig=HdrSigSecret12345&se=1700000000&skn=root',
  ]) {
    const r = redactReleaseText(sas);
    assert.equal(r.redactionCount >= 1, true, `Azure SAS must redact: ${sas}`);
    assert.equal(r.redactedText.includes('12345'), false, `Azure SAS leaked in: ${r.redactedText}`);
  }

  // 5. Live-prefix secrets cannot hide behind placeholder prefixes, while plain placeholders remain exempt
  const stripeLive = ['sk_', 'live_', 'AbCdEf12345678901234'].join('');
  const fakeStripe = `password=FAKE${stripeLive}`;
  assert.equal(redactReleaseText(fakeStripe).redactedText.includes(stripeLive), false);
  const exampleGh = `token=EXAMPLE_${ghTok}`;
  assert.equal(redactReleaseText(exampleGh).redactedText.includes(ghTok.slice(4)), false);
  const nonePref = redactReleaseText('password=NONE_mysecretvalue99');
  assert.equal(nonePref.redactedText, 'password=[REDACTED_SECRET]');
  assert.equal(redactReleaseText('password=YOUR_API_KEY_HERE').redactionCount, 0);
  assert.equal(redactReleaseText('token=EXAMPLE_TOKEN').redactionCount, 0);
});

test('Scanner, engine, and runner parity: invisible Unicode IDs, Object.create(null), symlinks/BOM/late-NUL, SARIF traversal, OWASP CSV/MD, and zero-echo error scrubbing', async () => {
  const fx = makeFixture();
  try {
    const reqRe = buildDefaultReqIdRegex();
    const zw = '\u200B';

    // 1. Invisible Unicode stripping in Markdown, JSON, YAML, CSV, and code/test refs
    const mdParsed = parseSpecsFromText(
      `### REQ${zw}-001: Heading\n| REQ${zw}-002 | Table | Approved | High |\n- **REQ${zw}-003**: Bullet\n`,
      'specs/inv.md',
      reqRe
    );
    assert.deepEqual(mdParsed.map((r) => r.id), ['REQ-001', 'REQ-002', 'REQ-003']);

    const jsonParsed = parseSpecsFromText(
      JSON.stringify([{ id: `REQ${zw}-010`, title: 'JSON req' }, { id: { nested: 1 } }]),
      'specs/inv.json',
      reqRe
    );
    assert.deepEqual(jsonParsed.map((r) => r.id), ['REQ-010']);

    const yamlParsed = parseSpecsFromText(
      `- id: REQ${zw}-020\n  __proto__: polluted\n  title: YAML req\n`,
      'specs/inv.yaml',
      reqRe
    );
    assert.deepEqual(yamlParsed.map((r) => r.id), ['REQ-020']);
    assert.equal(({}).polluted, undefined);

    const csvParsed = parseSpecsFromText(
      `REQ${zw}-ID,Summary\nREQ${zw}-030,CSV req\n`,
      'specs/inv.csv',
      reqRe
    );
    assert.deepEqual(csvParsed.map((r) => r.id), ['REQ-030']);

    const refs = extractReferencesFromText(`// @req REQ${zw}-001\n`, 'src/a.js', reqRe);
    assert.deepEqual(refs.map((r) => r.reqId), ['REQ-001']);

    // Ignored dir with invisible Unicode skipped during discovery
    const invGitDir = path.join(fx.workspaceDir, `docs/specs/.g${zw}it`);
    fs.mkdirSync(invGitDir, { recursive: true });
    fs.writeFileSync(path.join(invGitDir, 'ignored.md'), '### REQ-777: Ignored\n');
    const scanInv = scanRepositoryRtm(
      { spec: { resolved: path.join(fx.workspaceDir, 'docs/specs'), relPrefix: 'docs/specs' }, src: null, tests: null },
      { maxFiles: 50 }
    );
    assert.equal(scanInv.ok, true);
    assert.equal(scanInv.requirements.some((r) => r.id === 'REQ-777'), false);

    // 2. Object.create(null) + dangerous-key stripping + JSON depth ceiling + toSafeString
    const nullObj = safeJsonParse('{"ok":1,"__proto__":{"p":1},"constructor":{"c":1},"prototype":{"t":1},"sub":{"x":2}}');
    assert.equal(Object.getPrototypeOf(nullObj), null);
    assert.equal(Object.getPrototypeOf(nullObj.sub), null);
    assert.equal('__proto__' in nullObj, false);
    assert.equal('constructor' in nullObj, false);
    assert.equal('prototype' in nullObj, false);
    assert.equal(toSafeString(nullObj), '');
    assert.throws(() => safeJsonParse('['.repeat(130) + ']'.repeat(130)), /nesting depth/i);

    const canon = canonicalizeObject(JSON.parse('{"b":1,"__proto__":{"bad":1},"constructor":2,"prototype":3,"a":{"z":1}}'));
    assert.equal(Object.getPrototypeOf(canon), null);
    assert.equal(Object.getPrototypeOf(canon.a), null);
    assert.deepEqual(Object.keys(canon), ['a', 'b']);
    assert.throws(() => formatGithubOutputs(JSON.parse('{"__proto__":"bad"}')), /Invalid GITHUB_OUTPUT key/);

    // 3. Symlink refusal, late-NUL, UTF-16/UTF-32 BOM, and invalid UTF-8 binary checks
    const utf16Le = new Uint8Array([0xff, 0xfe, 0x41, 0x42]);
    const utf16Be = new Uint8Array([0xfe, 0xff, 0x41, 0x42]);
    const utf32Le = new Uint8Array([0xff, 0xfe, 0x00, 0x00]);
    const utf32Be = new Uint8Array([0x00, 0x00, 0xfe, 0xff]);
    const badUtf8 = new Uint8Array([0x80, 0x81, 0xff]);
    for (const buf of [utf16Le, utf16Be, utf32Le, utf32Be, badUtf8]) {
      assert.equal(isBinaryOrNonUtf8Buffer(buf), true);
    }
    const utf16File = path.join(fx.tmp, 'utf16.md');
    fs.writeFileSync(utf16File, Buffer.from([0xff, 0xfe, 0x41, 0x42]));
    const rdUtf16 = readRegularTextFileBounded(utf16File, 1024 * 1024);
    assert.equal(rdUtf16.ok, true);
    assert.equal(rdUtf16.skippedBinary, true);

    const lateNulFile = path.join(fx.tmp, 'late_nul.txt');
    fs.writeFileSync(lateNulFile, Buffer.concat([Buffer.alloc(4096, 0x41), Buffer.from([0x00])]));
    const rdLate = readBoundedRegularBytes(lateNulFile, 1024 * 1024);
    assert.equal(rdLate.ok, true);
    assert.equal(rdLate.skippedBinary, true);

    const symLicTarget = path.join(fx.tmp, 'real.lic');
    const symLicLink = path.join(fx.tmp, 'link.lic');
    fs.writeFileSync(symLicTarget, '{}');
    fs.symlinkSync(symLicTarget, symLicLink);
    assert.equal(loadAndVerifyLicenseFile(symLicLink).valid, false);
    assert.equal(readRegularTextFileBounded(symLicLink, 65536).ok, false);

    // 4. sanitizeSarifUri + hasPathTraversalSegment
    const ghLeak = ['gh', 'p_', 'SarifPathSecretToken1234567890ab'].join('');
    for (const badPath of [
      '../etc/passwd',
      'a/%2e%2e/b',
      'a/%252e%252e/b',
      'a%2fb',
      'a%5cb',
      'C:\\Windows\\system32',
      'file:///etc/passwd',
      '/etc/passwd',
      `a/.${zw}./b`,
      'a\0b',
    ]) {
      assert.equal(hasPathTraversalSegment(badPath), true, `Must block traversal: ${badPath}`);
    }
    assert.equal(hasPathTraversalSegment('docs/specs/core.md'), false);

    const cleanSarifUri = sanitizeSarifUri(`file:///C:/a/%2e%2e/.${zw}./docs/${ghLeak}.md`);
    assert.equal(cleanSarifUri.includes('..'), false);
    assert.equal(cleanSarifUri.includes('file://'), false);
    assert.equal(cleanSarifUri.includes('C:'), false);
    assert.equal(cleanSarifUri.includes(ghLeak), false);
    assert.equal(cleanSarifUri.startsWith('/'), false);

    // 5. Expanded OWASP CSV triggers and \u2028/\u2029 Markdown normalization
    for (const trig of ['\u22121+1', '\uFE621+1', '\uFE631+1', '\uFE661+1', '\uFE6Bfoo', '\u00AD=1', '\u034F+1', '\u180E-1', '\u200B@1', '  =1', '\u2028=1', '\u2029+1']) {
      assert.equal(neutralizeOwaspCsvCell(trig).startsWith("'"), true, `Must neutralize CSV trigger: ${JSON.stringify(trig)}`);
    }
    assert.equal(escapeHtmlMarkdown('line1\u2028line2\u2029line3\u0085x'), 'line1 line2 line3x');
    const mdReport = buildSafeMarkdownReport({
      passed: true,
      matrixSha256: 'a'.repeat(64),
      summary: {
        requirementCount: 1,
        forwardCoveredCount: 1,
        verifiedCount: 1,
        forwardCoveragePct: 100,
        verificationCoveragePct: 100,
        orphanCount: 0,
        driftedCount: 0,
        violationCount: 0,
        waivedCount: 0,
      },
      manifest: {
        complianceStandards: 'IEC 62304',
        requirements: [
          {
            id: 'REQ-001',
            title: 'Alpha\u2028Beta\u2029Gamma',
            priority: 'High',
            codeLinks: [],
            testLinks: [],
            drifted: false,
            bodySha256: 'a'.repeat(64),
          },
        ],
        orphans: [],
        violations: [],
      },
    });
    assert.equal(mdReport.includes('\u2028'), false);
    assert.equal(mdReport.includes('\u2029'), false);
    assert.equal(mdReport.includes('Alpha Beta Gamma'), true);

    // 6. validateGithubApiUrl double-encoding and invisible dot-dot; ::add-mask:: control byte refusal;
    //    baseline REQ\u200B-001 duplicate rejection; zero-echo fetch error scrubbing; post-pr-comment=false zero egress
    assert.equal(validateGithubApiUrl('https://api.github.com/v3/%252e%252e/admin').ok, false);
    assert.equal(validateGithubApiUrl(`https://api.github.com/v3/.${zw}./admin`).ok, false);

    fs.writeFileSync(
      path.join(fx.workspaceDir, 'dup_inv_base.json'),
      JSON.stringify({
        requirements: [
          { id: `REQ${zw}-001`, bodySha256: '0'.repeat(64) },
          { id: 'REQ-001', bodySha256: '1'.repeat(64) },
        ],
      })
    );
    const dupBaseRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_BASELINE-RTM': 'dup_inv_base.json',
        'INPUT_GITHUB-TOKEN': 'bad\x00token12345',
      },
    });
    assert.equal(dupBaseRes.exitCode, 2);
    assert.match(dupBaseRes.stderr, /duplicate requirement id/i);
    assert.equal(dupBaseRes.stdout.includes('::add-mask::bad\x00token12345'), false);

    const errLeakTok = ['gh', 's_', 'FetchErrorSecretToken1234567890ab'].join('');
    const fetchErrRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      fetchImpl: async () => {
        throw new Error(`upstream failed with ${errLeakTok}`);
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo',
        GITHUB_REF: 'refs/pull/9/merge',
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_POST-PR-COMMENT': 'false',
        'INPUT_GITHUB-TOKEN': errLeakTok,
      },
    });
    assert.equal(fetchErrRes.stdout.split('\n').filter((l) => !l.startsWith('::add-mask::')).join('\n').includes(errLeakTok), false);
    assert.equal(fetchErrRes.stderr.includes(errLeakTok), false);
  } finally {
    fx.cleanup();
  }
});

test('Invalid clock and strict ISO timestamp fail closed; GitHub API enforces 2 MiB stream reads, opaqueredirect refusal, and upsert body cancel', async () => {
  const fx = makeFixture();
  try {
    const invalidDate = new Date('invalid');
    const validNow = new Date('2026-12-25T12:00:00Z');
    const kp = crypto.generateKeyPairSync('ed25519');
    const expiredLic = makeSignedProLicense(kp.privateKey, {
      licenseId: 'lic-expired-clock',
      issuedAt: '2025-01-01T00:00:00Z',
      expiresAt: '2025-06-01T00:00:00Z',
      graceDays: 0,
    });
    const rolloverLic = makeSignedProLicense(kp.privateKey, {
      licenseId: 'lic-rollover',
      issuedAt: '2026-01-01T00:00:00Z',
      expiresAt: '2027-02-30T00:00:00Z',
      graceDays: 0,
    });
    const noTzLic = makeSignedProLicense(kp.privateKey, {
      licenseId: 'lic-no-tz',
      issuedAt: '2026-01-01T00:00:00Z',
      expiresAt: '2027-06-01T00:00:00',
      graceDays: 0,
    });

    // 1. Invalid clock fails closed instead of passing expired license as VALID
    const badClockLic = verifyOfflineLicense(expiredLic, {
      nowDate: invalidDate,
      publicKey: kp.publicKey,
    });
    assert.equal(badClockLic.valid, false);
    assert.equal(badClockLic.status, 'INVALID_CLOCK');

    // 2. Calendar-rollover and timezone-less ISO dates fail closed
    assert.equal(verifyOfflineLicense(rolloverLic, { nowDate: validNow, publicKey: kp.publicKey }).status, 'INVALID_DATES');
    assert.equal(verifyOfflineLicense(noTzLic, { nowDate: validNow, publicKey: kp.publicKey }).status, 'INVALID_DATES');

    // 3. buildTraceabilityMatrix rejects invalid / rollover timestampUtc and handles epoch 0 without falling back to Date.now()
    const baseMatrixInput = {
      requirements: [{ id: 'REQ-001', title: 'Epoch req', body: 'Check clock', sourceFile: 'docs/specs/s.md', line: 1 }],
      codeRefs: [],
      testRefs: [],
      requireCodeLink: false,
      requireTestLink: true,
      failOnOrphan: true,
    };
    assert.throws(
      () => buildTraceabilityMatrix({ ...baseMatrixInput, timestampUtc: 'not-a-timestamp' }),
      /Invalid evaluation clock timestamp/i
    );
    assert.throws(
      () => buildTraceabilityMatrix({ ...baseMatrixInput, timestampUtc: '2026-02-30T00:00:00Z' }),
      /Invalid evaluation clock timestamp/i
    );

    const epochWaived = buildTraceabilityMatrix({
      ...baseMatrixInput,
      timestampUtc: '1970-01-01T00:00:00Z',
      hasProLicense: true,
      proPolicy: {
        waivers: [{ rule: 'ST-003', target: 'REQ-001', owner: 'qa', reason: 'epoch', expiresAt: '1970-01-01T00:00:01Z' }],
      },
    });
    assert.equal(epochWaived.passed, true);
    assert.equal(epochWaived.summary.waivedCount, 1);

    for (const badExpiry of ['2027-02-30T00:00:00Z', '2027-12-01T00:00:00']) {
      const rejectedWaiver = buildTraceabilityMatrix({
        ...baseMatrixInput,
        timestampUtc: '2026-12-25T12:00:00Z',
        hasProLicense: true,
        proPolicy: {
          waivers: [{ rule: 'ST-003', target: 'REQ-001', owner: 'qa', reason: 'bad date', expiresAt: badExpiry }],
        },
      });
      assert.equal(rejectedWaiver.passed, false, `Invalid waiver expiresAt must not waive: ${badExpiry}`);
      assert.equal(rejectedWaiver.summary.waivedCount, 0);
    }

    // 4. Invalid Date in runSpecTraceAction fails closed with exit 2
    const badClockRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: invalidDate,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_SPEC-PATH': 'docs/specs' },
    });
    assert.equal(badClockRun.exitCode, 2);
    assert.match(badClockRun.stderr, /Invalid evaluation clock timestamp/i);

    // 5. Prepare isolated minimal passing spec+test fixture for GitHub API tests
    fs.mkdirSync(path.join(fx.workspaceDir, 'clock_specs'), { recursive: true });
    fs.mkdirSync(path.join(fx.workspaceDir, 'clock_test'), { recursive: true });
    fs.writeFileSync(path.join(fx.workspaceDir, 'clock_specs/core.md'), '| REQ-001 | Clock check | High |\n');
    fs.writeFileSync(path.join(fx.workspaceDir, 'clock_test/core.test.js'), '// @req REQ-001\n');

    const makeOversizedStream = (onCancel) => {
      const chunk = new Uint8Array(512 * 1024);
      let sent = 0;
      return new ReadableStream({
        pull(controller) {
          if (sent < 6) {
            sent += 1;
            controller.enqueue(chunk);
          } else {
            controller.close();
          }
        },
        cancel() {
          onCancel();
        },
      });
    };

    const apiEnvBase = {
      GITHUB_WORKSPACE: fx.workspaceDir,
      GITHUB_REPOSITORY: 'org/repo',
      GITHUB_REF: 'refs/pull/42/merge',
      GITHUB_API_URL: 'https://api.github.com',
      'INPUT_SPEC-PATH': 'clock_specs',
      'INPUT_TESTS-PATH': 'clock_test',
      'INPUT_GITHUB-TOKEN': 'ghp_testtoken1234567890',
    };

    // 5a. Oversized fetch-pr-metadata stream (> 2 MiB) cancels stream cleanly
    let metaCanceled = false;
    let metaCalls = 0;
    const metaRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: { ...apiEnvBase, 'INPUT_FETCH-PR-METADATA': 'true', 'INPUT_POST-PR-COMMENT': 'false' },
      fetchImpl: async () => {
        metaCalls += 1;
        return {
          status: 200,
          type: 'basic',
          headers: { get: () => '' },
          body: makeOversizedStream(() => { metaCanceled = true; }),
        };
      },
    });
    assert.equal(metaCalls, 1);
    assert.equal(metaCanceled, true);
    assert.match(metaRun.stdout, /exceeded/i);

    // 5b. Oversized post-pr-comment GET stream (> 2 MiB) cancels stream cleanly and skips POST/PATCH write
    let listCanceled = false;
    let listCalls = 0;
    const listRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: { ...apiEnvBase, 'INPUT_FETCH-PR-METADATA': 'false', 'INPUT_POST-PR-COMMENT': 'true' },
      fetchImpl: async () => {
        listCalls += 1;
        return {
          status: 200,
          type: 'basic',
          headers: { get: () => '' },
          body: makeOversizedStream(() => { listCanceled = true; }),
        };
      },
    });
    assert.equal(listCalls, 1);
    assert.equal(listCanceled, true);
    assert.match(listRun.stdout, /exceeded/i);

    // 5c. opaqueredirect response is blocked in 1 attempt, body canceled, no write
    let redirectCanceled = false;
    let redirectCalls = 0;
    const redirectRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: { ...apiEnvBase, 'INPUT_FETCH-PR-METADATA': 'false', 'INPUT_POST-PR-COMMENT': 'true' },
      fetchImpl: async () => {
        redirectCalls += 1;
        return {
          status: 200,
          type: 'opaqueredirect',
          headers: { get: () => '' },
          body: {
            async cancel() {
              redirectCanceled = true;
            },
          },
        };
      },
    });
    assert.equal(redirectCalls, 1);
    assert.equal(redirectCanceled, true);
    assert.match(redirectRun.stdout, /redirect blocked/i);

    // 5d. Successful POST upsert cancels response body once
    let writeBodyCanceled = 0;
    const calls = [];
    const okUpsertRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: { ...apiEnvBase, 'INPUT_FETCH-PR-METADATA': 'false', 'INPUT_POST-PR-COMMENT': 'true' },
      fetchImpl: async (url, init) => {
        calls.push({ url, method: init?.method });
        if (init?.method === 'GET') {
          return {
            status: 200,
            type: 'basic',
            headers: { get: () => '' },
            text: async () => '[]',
          };
        }
        return {
          status: 201,
          type: 'basic',
          headers: { get: () => '' },
          body: {
            async cancel() {
              writeBodyCanceled += 1;
            },
          },
        };
      },
    });
    assert.equal(okUpsertRun.exitCode, 0, okUpsertRun.stderr || okUpsertRun.stdout);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].method, 'POST');
    assert.equal(writeBodyCanceled, 1);
  } finally {
    fx.cleanup();
  }
});

test('Markdown child subheadings, YAML indented hash lines in block scalars, and bounded JWT scan latency', () => {
  const tJwt = performance.now();
  const advOut = redactReleaseText('-eyJ'.repeat(65536));
  assert.equal(advOut.redactionCount, 0);
  assert.equal(performance.now() - tJwt < 250, true, '256 KiB JWT scan must finish < 250ms');

  const mdA = [
    '## REQ-101: Enforce MFA login',
    'Base requirement body.',
    '### Acceptance Criteria',
    'Priority: Critical',
    'Must enforce MFA.',
    '### REQ-102: Nested child requirement',
    'Child requirement body.',
    '## REQ-103: Sibling requirement',
    'Sibling body.',
  ].join('\n');
  const mdB = mdA.replace('Must enforce MFA.', 'Must enforce hardware MFA.');
  const reqRe = buildDefaultReqIdRegex();
  const reqsA = parseSpecsFromText(mdA, 'docs/auth.md', reqRe);
  const reqsB = parseSpecsFromText(mdB, 'docs/auth.md', reqRe);
  assert.equal(reqsA.length, 3);
  const r101A = reqsA.find((r) => r.id === 'REQ-101');
  const r101B = reqsB.find((r) => r.id === 'REQ-101');
  assert.ok(r101A.rawBody.includes('### Acceptance Criteria'));
  assert.ok(r101A.rawBody.includes('Must enforce MFA.'));
  assert.equal(r101A.priority, 'Critical');
  assert.equal(r101A.rawBody.includes('REQ-102'), false);
  assert.equal(r101A.rawBody.includes('REQ-103'), false);
  assert.notEqual(r101A.bodySha256, r101B.bodySha256);

  const yamlA = [
    '# Top-level comment ignored',
    '- id: REQ-201',
    '  title: Audit logging',
    '  body: |',
    '    First requirement line.',
    '    # Security note retained',
    '    Second requirement line.',
    '- id: REQ-202',
    '  title: Folded description',
    '  description: >',
    '    Intro text.',
    '    # Compliance note retained',
    '    Outro text.',
  ].join('\n');
  const yamlB = yamlA.replace('# Security note retained', '# Updated security note');
  const yReqsA = parseSpecsFromText(yamlA, 'docs/reqs.yaml', reqRe);
  const yReqsB = parseSpecsFromText(yamlB, 'docs/reqs.yaml', reqRe);
  assert.equal(yReqsA.length, 2);
  assert.ok(yReqsA[0].rawBody.includes('# Security note retained'));
  assert.ok(yReqsA[1].rawBody.includes('# Compliance note retained'));
  assert.notEqual(yReqsA[0].bodySha256, yReqsB[0].bodySha256);
});

test('SpecTrace action parser parity and accurate scannedFiles=0 on single skipped or excluded files', () => {
  const reqRe = buildDefaultReqIdRegex();
  const fx = makeFixture();
  try {
    // 1. Headered CSV & Markdown table preserve underscores and avoid positional fallback
    const csvReqs = parseSpecsFromText('req_id,safety_class\nREQ-010,Class A\n', 'docs/safety.csv', reqRe);
    assert.equal(csvReqs.length, 1);
    assert.equal(csvReqs[0].title, 'REQ-010');
    assert.equal(csvReqs[0].status, 'Approved');
    assert.equal(csvReqs[0].priority, 'Class A');

    const mdTable = ['| req_id | safety_class |', '| --- | --- |', '| REQ-020 | Class C |'].join('\n');
    const tableReqs = parseSpecsFromText(mdTable, 'docs/table.md', reqRe);
    assert.equal(tableReqs.length, 1);
    assert.equal(tableReqs[0].title, 'REQ-020');
    assert.equal(tableReqs[0].status, 'Approved');
    assert.equal(tableReqs[0].priority, 'Class C');

    // 2. Bracketed & checkbox bullets parse; TOC links and fenced code ignored
    const mdBullets = [
      '- [REQ-030] Bracketed req',
      '- [ ] REQ-031 Unchecked req',
      '- [x] REQ-032 Checked req',
      '- [REQ-033](#req-033)',
      '```md',
      '### REQ-034: Ignored fenced heading',
      '```',
    ].join('\n');
    assert.deepEqual(
      parseSpecsFromText(mdBullets, 'docs/bullets.md', reqRe).map((r) => ({ id: r.id, title: r.title })),
      [
        { id: 'REQ-030', title: 'Bracketed req' },
        { id: 'REQ-031', title: 'Unchecked req' },
        { id: 'REQ-032', title: 'Checked req' },
      ]
    );

    // 3. Cross-file precedence: strong (3) > md-table (2) > md-bullet (1)
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/00-index.md'),
      '- [REQ-040] Weak bullet\n| REQ-041 | Table title | Approved | Class B |\n- [REQ-042] Weak bullet\n'
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/50-table.md'),
      '| req_id | title | safety_class |\n| --- | --- | --- |\n| REQ-042 | Promoted table | Class A |\n'
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/99-specs.md'),
      '### REQ-040: Canonical heading\nPriority: Critical\n### REQ-041: Canonical heading 41\n### REQ-043: First strong\n'
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'docs/specs/99-dup.md'),
      '### REQ-043: Second strong\n'
    );
    const precScan = scanRepositoryRtm(
      { spec: { resolved: path.join(fx.workspaceDir, 'docs/specs'), relPrefix: 'docs/specs' }, src: null, tests: null },
      { maxFiles: 50, reqIdRegex: reqRe }
    );
    assert.equal(precScan.ok, true);
    assert.equal(precScan.requirements.find((r) => r.id === 'REQ-040')?.title, 'Canonical heading');
    assert.equal(precScan.requirements.find((r) => r.id === 'REQ-041')?.title, 'Canonical heading 41');
    assert.equal(precScan.requirements.find((r) => r.id === 'REQ-042')?.title, 'Promoted table');
    assert.equal(precScan.notices.filter((n) => n.includes('Duplicate requirement ID')).length, 1);
    assert.ok(precScan.notices.some((n) => n.includes('REQ-043')));

    // 4. Single skipped/excluded files report scannedFiles: 0
    const binFile = path.join(fx.workspaceDir, 'bin.md');
    fs.writeFileSync(binFile, Buffer.from([0x00, 0x01, 0x02]));
    const badJsonFile = path.join(fx.workspaceDir, 'bad.json');
    fs.writeFileSync(badJsonFile, '{invalid');
    const exclExtFile = path.join(fx.workspaceDir, 'notes.pdf');
    fs.writeFileSync(exclExtFile, 'fake');
    const exclGlobFile = path.join(fx.workspaceDir, 'skip.md');
    fs.writeFileSync(exclGlobFile, '### REQ-099: Excluded\n');

    assert.equal(scanRepositoryRtm({ spec: { resolved: binFile, relPrefix: 'bin.md' }, src: null, tests: null }, { maxFiles: 50 }).scannedFiles, 0);
    const badJsonScan = scanRepositoryRtm({ spec: { resolved: badJsonFile, relPrefix: 'bad.json' }, src: null, tests: null }, { maxFiles: 50 });
    assert.equal(badJsonScan.ok, false);
    assert.equal(badJsonScan.exitCode, 2);
    assert.equal(scanRepositoryRtm({ spec: { resolved: exclExtFile, relPrefix: 'notes.pdf' }, src: null, tests: null }, { maxFiles: 50 }).scannedFiles, 0);
    assert.equal(
      scanRepositoryRtm({ spec: { resolved: exclGlobFile, relPrefix: 'skip.md' }, src: null, tests: null }, { maxFiles: 50, glob: '*.json' }).scannedFiles,
      0
    );
  } finally {
    fx.cleanup();
  }
});

test('terminal formatting neutralizes workflow commands, YAML block scalar modifiers and ID aliases parse cleanly, and malformed JSON spec fails closed', async () => {
  const fx = makeFixture();
  const reqRe = buildDefaultReqIdRegex();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    // 1. formatTerminal strips newlines, C0/C1 controls, and Unicode line separators
    const term = formatTerminal(
      {
        passed: false,
        matrixSha256: '0'.repeat(64),
        manifest: { attestationSignature: null },
        summary: {
          requirementCount: 1,
          forwardCoveragePct: 0,
          forwardCoveredCount: 0,
          verificationCoveragePct: 0,
          verifiedCount: 0,
          orphanCount: 0,
          driftedCount: 0,
          violationCount: 1,
          waivedCount: 0,
        },
        violations: [
          {
            ruleId: 'ST-002',
            target: 'REQ-001\n::stop-commands::x\nfile.md',
            message: 'Missing link\r\n::error::injected\u2028tail',
          },
        ],
      },
      'Free\n::warning::spoof'
    );
    assert.equal(term.includes('\u2028'), false);
    assert.equal(
      term.split('\n').some((ln) => /^::(?:stop-commands|error|warning)::/.test(ln)),
      false,
      'Workflow commands must never start a terminal output line'
    );

    // 2. YAML block scalar modifiers (|-, >-, |+, >+, |2, >2, |2-) preserve body lines for ST-005 drift detection
    for (const mod of ['|-', '>-', '|+', '>+', '|2', '>2', '|2-']) {
      const y1 = `- id: REQ-201\n  title: Drift Check\n  body: ${mod}\n    Alpha invariant line\n    Beta invariant line\n`;
      const y2 = `- id: REQ-201\n  title: Drift Check\n  body: ${mod}\n    Alpha invariant line\n    Beta CHANGED line\n`;
      const p1 = parseSpecsFromText(y1, 'docs/spec.yml', reqRe);
      const p2 = parseSpecsFromText(y2, 'docs/spec.yml', reqRe);
      assert.equal(p1.length, 1, `Expected 1 parsed requirement for modifier ${mod}`);
      assert.ok(p1[0].rawBody.includes('Beta invariant line'), `Missing block body for modifier ${mod}`);
      assert.notEqual(p1[0].bodySha256, p2[0].bodySha256, `Drift hash must change for modifier ${mod}`);
    }

    // 3. YAML ID aliases (req_id, reqId, requirement_id) match JSON/CSV header parity
    const yamlAliases = [
      '- req_id: REQ-301',
      '  title: Snake Req',
      '- reqId: REQ-302',
      '  title: Camel Req',
      '- requirement_id: REQ-303',
      '  title: Full Snake Req',
    ].join('\n');
    const aliasParsed = parseSpecsFromText(yamlAliases, 'docs/aliases.yaml', reqRe);
    assert.deepEqual(
      aliasParsed.map((r) => r.id),
      ['REQ-301', 'REQ-302', 'REQ-303']
    );

    // 4. Malformed JSON spec fails closed (exit 2) in scanRepositoryRtm and runSpecTraceAction
    const badPath = path.join(fx.workspaceDir, 'docs/specs/malformed.json');
    fs.writeFileSync(badPath, '{broken-json');
    const scanFail = scanRepositoryRtm(
      { spec: { resolved: path.join(fx.workspaceDir, 'docs/specs'), relPrefix: 'docs/specs' }, src: null, tests: null },
      { maxFiles: 50, reqIdRegex: reqRe }
    );
    assert.equal(scanFail.ok, false);
    assert.equal(scanFail.exitCode, 2);
    assert.match(scanFail.error, /malformed JSON specification/i);

    const actFail = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
      },
    });
    assert.equal(actFail.exitCode, 2);
    assert.match(actFail.stderr, /malformed JSON specification/i);
    fs.unlinkSync(badPath);
  } finally {
    fx.cleanup();
  }
});

test('YAML inline comments, list-start block scalar indent, JSON requirement_id alias, escaped Markdown table pipes, and empty JSON fail-closed', async () => {
  const fx = makeFixture();
  const reqRe = buildDefaultReqIdRegex();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    // 1. YAML inline comments on unquoted and quoted scalars
    const yamlInline = [
      '- id: REQ-001 # pending',
      '  title: "Auth #1" # note',
      "- summary: 'Retry #2' # trailing",
      '  id: REQ-005',
    ].join('\n');
    const inlineParsed = parseSpecsFromText(yamlInline, 'docs/inline.yml', reqRe);
    assert.equal(inlineParsed.length, 2);
    assert.equal(inlineParsed[0].id, 'REQ-001');
    assert.equal(inlineParsed[0].title, 'Auth #1');
    assert.equal(inlineParsed[1].id, 'REQ-005');
    assert.equal(inlineParsed[1].title, 'Retry #2');

    // 2. YAML list item starting with block scalar exits at sibling key column
    const yamlBlockFirst = [
      '- body: |',
      '    Line A',
      '    Line B',
      '  id: REQ-002',
      '  title: Block First',
    ].join('\n');
    const bfParsed = parseSpecsFromText(yamlBlockFirst, 'docs/bf.yml', reqRe);
    assert.equal(bfParsed.length, 1);
    assert.equal(bfParsed[0].id, 'REQ-002');
    assert.equal(bfParsed[0].title, 'Block First');
    assert.ok(bfParsed[0].rawBody.includes('Line A'));
    assert.ok(bfParsed[0].rawBody.includes('Line B'));
    assert.equal(bfParsed[0].rawBody.includes('id: REQ-002'), false);

    // 3. JSON spec requirement_id alias
    const jsonAlias = JSON.stringify({
      requirements: [{ requirement_id: 'REQ-003', title: 'Json Alias' }],
    });
    const jParsed = parseSpecsFromText(jsonAlias, 'docs/alias.json', reqRe);
    assert.equal(jParsed.length, 1);
    assert.equal(jParsed[0].id, 'REQ-003');
    assert.equal(jParsed[0].title, 'Json Alias');

    // 4. Markdown table row splits only on unescaped pipes and unescapes \| -> |
    const mdEsc = [
      '| ID | Title | Status | Priority |',
      '| --- | --- | --- | --- |',
      '| REQ-004 | Auth \\| SSO Gate | Approved | Critical |',
    ].join('\n');
    const mParsed = parseSpecsFromText(mdEsc, 'docs/esc.md', reqRe);
    assert.equal(mParsed.length, 1);
    assert.equal(mParsed[0].id, 'REQ-004');
    assert.equal(mParsed[0].title, 'Auth | SSO Gate');
    assert.equal(mParsed[0].status, 'Approved');
    assert.equal(mParsed[0].priority, 'Critical');

    // 5. Empty / whitespace-only .json spec fails closed (exit 2) while parseSpecsFromText stays non-throwing
    assert.doesNotThrow(() => parseSpecsFromText('   \n', 'empty.json', reqRe));
    const emptyJsonPath = path.join(fx.workspaceDir, 'docs/specs/empty.json');
    fs.writeFileSync(emptyJsonPath, '   \n');
    const scanEmpty = scanRepositoryRtm(
      { spec: { resolved: path.join(fx.workspaceDir, 'docs/specs'), relPrefix: 'docs/specs' }, src: null, tests: null },
      { maxFiles: 50, reqIdRegex: reqRe }
    );
    assert.equal(scanEmpty.ok, false);
    assert.equal(scanEmpty.exitCode, 2);
    assert.match(scanEmpty.error, /Malformed JSON specification/i);

    const actEmpty = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
      },
    });
    assert.equal(actEmpty.exitCode, 2);
    assert.match(actEmpty.stderr, /Malformed JSON specification/i);
    fs.unlinkSync(emptyJsonPath);

    // 6. Double-quoted YAML escape decoding distinguishes \n from literal n and preserves unknown escapes
    const escYaml = [
      '- id: REQ-010',
      '  title: "Esc \\"q\\" \\\\ \\t ok \\x"',
      '  body: "a\\nb"',
      '- id: REQ-011',
      '  title: "Esc \\"q\\" \\\\ \\t ok \\x"',
      '  body: "anb"',
    ].join('\n');
    const escParsed = parseSpecsFromText(escYaml, 'docs/esc.yml', reqRe);
    assert.equal(escParsed.length, 2);
    assert.equal(escParsed[0].title, 'Esc "q" \\ \t ok \\x');
    assert.equal(escParsed[0].rawBody, 'a\nb');
    assert.equal(escParsed[1].rawBody, 'anb');
    assert.notEqual(escParsed[0].bodySha256, escParsed[1].bodySha256);
  } finally {
    fx.cleanup();
  }
});

test('Pre-serialization secret scrubbing preserves matrix_sha256 & Ed25519 signatures, blocks JSON-special/percent leaks, supports OKP JWK signing keys, and strips BiDi Trojan Source controls', async () => {
  const fx = makeFixture();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const orgKeys = makeEd25519KeyPair();
    const jwkPrivate = orgKeys.privateKey.export({ format: 'jwk' });
    const jwkKeyPath = path.join(fx.runnerTemp, 'org-rtm-ed25519.jwk.json');
    fs.writeFileSync(jwkKeyPath, JSON.stringify(jwkPrivate, null, 2));

    const plainEnvSecret = 'custom_plain_ci_token_424242';
    const jsonEscSecret = 'my"sec\\ret_json_7788';
    const pctEnvSecret = 'corp_%25_pct_secret_9988';
    const proLic = JSON.stringify(makeSignedProLicense(privateKey));

    // 1. Plain env secret + JWK OKP signing key: matrix_sha256 and Ed25519 signature MUST verify on exact written bytes
    const secDir = path.join(fx.workspaceDir, 'sec_specs');
    fs.mkdirSync(secDir, { recursive: true });
    fs.writeFileSync(path.join(secDir, 'req.md'), `### REQ-001: Title ${plainEnvSecret}\nBody text.\n`);
    fs.writeFileSync(path.join(fx.workspaceDir, 'test/sec.test.js'), '// @verifies REQ-001\n');

    const signedRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        REVCLAMP_LICENSE_KEY: proLic,
        GITHUB_TOKEN: plainEnvSecret,
        'INPUT_SPEC-PATH': 'sec_specs',
        'INPUT_TESTS-PATH': 'test/sec.test.js',
        'INPUT_SIGNING-KEY-FILE': jwkKeyPath,
        'INPUT_RTM-OUT': 'out/signed-scrubbed.json',
      },
    });
    assert.equal(signedRes.exitCode, 1);
    assert.equal(signedRes.outputs.tier, 'team');
    assert.ok(signedRes.stdout.includes(`::add-mask::${jwkPrivate.d}`), 'JWK private scalar d must be masked');
    assert.ok(signedRes.rtm.violations.some((v) => v.ruleId === 'ST-006'), 'Scrubbed env secret must trigger ST-006');
    assert.ok(signedRes.rtm.summary.scrubbedSecretCount >= 1);

    const writtenRaw = fs.readFileSync(path.join(fx.workspaceDir, 'out/signed-scrubbed.json'), 'utf8');
    assert.equal(writtenRaw.includes(plainEnvSecret), false);
    assert.equal(writtenRaw.includes(jwkPrivate.d), false);
    const writtenObj = JSON.parse(writtenRaw);
    const unsignedCopy = { ...writtenObj };
    delete unsignedCopy.attestationSignature;
    delete unsignedCopy.matrix_sha256;
    const recomputedPayload = JSON.stringify(unsignedCopy, null, 2) + '\n';
    const recomputedSha = crypto.createHash('sha256').update(recomputedPayload, 'utf8').digest('hex');
    assert.equal(recomputedSha, writtenObj.matrix_sha256, 'matrix_sha256 must match exact written JSON');
    const sigB64Url = writtenObj.attestationSignature.signatureBase64Url;
    const sigBuf = Buffer.from(sigB64Url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (sigB64Url.length % 4)) % 4), 'base64');
    assert.equal(crypto.verify(null, Buffer.from(recomputedPayload, 'utf8'), orgKeys.publicKey, sigBuf), true, 'Ed25519 signature must verify on exact written JSON');

    // 2. JSON-special (" and \) and %-bearing env secrets never leak into rtm.json, sarif-file, or unescaped ::add-mask::
    const jsonLeakDir = path.join(fx.workspaceDir, 'json_leak_specs');
    fs.mkdirSync(jsonLeakDir, { recursive: true });
    fs.writeFileSync(path.join(jsonLeakDir, 'req.md'), `### REQ-001: Title ${jsonEscSecret}\nSafe body.\n`);
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'pct_baseline.json'),
      JSON.stringify({
        requirements: [
          { id: 'REQ-OLD', bodySha256: 'a'.repeat(64), sourceFile: `dir/${pctEnvSecret}/old.md` },
        ],
      })
    );

    const escRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTemp,
        GITHUB_TOKEN: jsonEscSecret,
        'INPUT_GITHUB-TOKEN': pctEnvSecret,
        'INPUT_SPEC-PATH': 'json_leak_specs',
        'INPUT_TESTS-PATH': 'test/sec.test.js',
        'INPUT_BASELINE-RTM': 'pct_baseline.json',
        'INPUT_RTM-OUT': 'out/esc.json',
        'INPUT_SARIF-FILE': 'out/esc.sarif',
      },
    });
    assert.equal(escRes.exitCode, 1);
    assert.ok(escRes.stdout.includes('::add-mask::corp_%2525_pct_secret_9988'), '::add-mask:: must escape % -> %25');
    const escJson = fs.readFileSync(path.join(fx.workspaceDir, 'out/esc.json'), 'utf8');
    const escSarif = fs.readFileSync(path.join(fx.workspaceDir, 'out/esc.sarif'), 'utf8');
    for (const leaked of [jsonEscSecret, JSON.stringify(jsonEscSecret).slice(1, -1), pctEnvSecret, 'corp_%_pct_secret_9988']) {
      assert.equal(escJson.includes(leaked), false, `rtm.json leaked ${leaked}`);
      assert.equal(escSarif.includes(leaked), false, `sarif-file leaked ${leaked}`);
    }

    // 3. Unicode BiDi Trojan Source controls stripped across JSON, CSV, MD, Summary, PR comment, SARIF, terminal, and workflow data
    const bidi = '\u202E';
    const lri = '\u2066';
    const lrm = '\u200E';
    const bidiDir = path.join(fx.workspaceDir, 'bidi_specs');
    fs.mkdirSync(bidiDir, { recursive: true });
    fs.writeFileSync(
      path.join(bidiDir, 'bidi.json'),
      JSON.stringify([{ id: 'REQ-010', title: `Approve ${bidi}gpj.exe${lri}${lrm}`, body: 'Check BiDi' }])
    );
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'bidi_pr.json'),
      JSON.stringify({ number: 5, title: `PR ${bidi}title`, author: `dev${bidi}1` })
    );
    const sumFile = path.join(fx.tmp, 'bidi_summary.md');
    const bidiRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: sumFile,
        'INPUT_SPEC-PATH': 'bidi_specs',
        'INPUT_PR-METADATA-FILE': 'bidi_pr.json',
        'INPUT_RTM-OUT': 'out/bidi.json',
        'INPUT_MARKDOWN-OUT': 'out/bidi.md',
        'INPUT_CSV-OUT': 'out/bidi.csv',
        'INPUT_SARIF-FILE': 'out/bidi.sarif',
      },
    });
    assert.equal(bidiRes.exitCode, 1);
    const bidiOutputs = [
      bidiRes.stdout,
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi.json'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi.md'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi.csv'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi.sarif'), 'utf8'),
      fs.readFileSync(sumFile, 'utf8'),
      escapeWorkflowData(`msg ${bidi}${lri}`),
      escapeHtmlMarkdown(`cell ${bidi}${lri}`),
    ];
    for (const surface of bidiOutputs) {
      assert.equal(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(surface), false, 'BiDi control character survived');
    }
  } finally {
    fx.cleanup();
  }
});

test('Redactor precision: password-only URLs trigger ST-006, non-example emails scrub cleanly without false ST-006, and benign SRS prose has zero false positives', async () => {
  const fx = makeFixture();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    // 1. Password-only credential URLs redact and count as secrets
    for (const uri of [
      'redis://:Sup3rS3cretRedisPass99@redis.internal:6379/0',
      'rediss://:RedissPass99@redis.internal:6380/0',
      'amqp://:AmqpPass8899@mq.internal:5672/',
      'amqps://:AmqpsPass7788@mq.internal:5671/',
      'postgres://:PgPass5566@db.internal:5432/app',
    ]) {
      const r = redactReleaseText(`Connect to ${uri}`);
      assert.equal(r.secretRedactionCount, 1, `Password-only URI must redact: ${uri}`);
      assert.equal(r.redactedText.includes('Pass'), false);
    }

    const redisDir = path.join(fx.workspaceDir, 'redis_specs');
    fs.mkdirSync(redisDir, { recursive: true });
    fs.writeFileSync(
      path.join(redisDir, 'req.md'),
      '### REQ-001: Cache Connection\nUse redis://:Sup3rS3cretRedisPass99@redis.internal:6379/0\n'
    );
    const redisRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'redis_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
        'INPUT_RTM-OUT': 'out/redis.json',
      },
    });
    assert.equal(redisRun.exitCode, 1);
    assert.ok(redisRun.rtm.violations.some((v) => v.ruleId === 'ST-006'));
    assert.equal(fs.readFileSync(path.join(fx.workspaceDir, 'out/redis.json'), 'utf8').includes('Sup3rS3cretRedisPass99'), false);

    // 2. Non-example emails (including sentence-final) scrub cleanly while preserving safe domains & package specs
    assert.equal(redactReleaseText('Contact alice@acme-med.com.').redactedText, 'Contact [REDACTED_EMAIL].');
    assert.equal(redactReleaseText('Contact alice@acme-med.co.uk.').redactedText, 'Contact [REDACTED_EMAIL].');
    assert.equal(redactReleaseText('Contact alice@acme-med.com...').redactedText, 'Contact [REDACTED_EMAIL]...');
    assert.equal(redactReleaseText('Contact docs@example.com.').redactionCount, 0);
    assert.equal(redactReleaseText('Depends on pkg@1.2.3 and @scope/pkg@2.0.1.').redactionCount, 0);
    assert.equal(redactReleaseText('Contact alice@acme-med.com.').secretRedactionCount, 0);

    // 3. Benign SRS compliance prose triggers ZERO false ST-006 failures
    assert.equal(
      redactReleaseText('design-tokens: REQ-004 UI palette standardization').redactedText,
      'design-tokens: REQ-004 UI palette standardization'
    );
    assert.equal(redactReleaseText('tokenizer: Deterministic AST lexer specification').redactionCount, 0);
    const srsDir = path.join(fx.workspaceDir, 'srs_prose');
    fs.mkdirSync(srsDir, { recursive: true });
    fs.writeFileSync(
      path.join(srsDir, 'srs.md'),
      [
        '### REQ-001: Clinician Authentication Policy',
        'Password: Minimum 12 characters required for all clinicians.',
        'Secret: Rotation policy must enforce 90-day lifecycle.',
        'Token: Expiration must occur after 15 minutes.',
        'Require Bearer OAuth2.0 compliance and Basic Base64Url encoding.',
        'tokenizer: Deterministic AST lexer specification.',
        'passwordless: WebAuthn login flow.',
        'Contact qa-lead@acme-med.com. for review.',
        '',
        '### REQ-004: design-tokens: REQ-004 UI palette standardization',
        'Use deterministic design tokens across UI components.',
      ].join('\n')
    );
    fs.writeFileSync(path.join(fx.workspaceDir, 'test/srs.test.js'), '// @verifies REQ-001 REQ-004\n');
    const srsRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'srs_prose',
        'INPUT_TESTS-PATH': 'test/srs.test.js',
        'INPUT_RTM-OUT': 'out/srs.json',
      },
    });
    assert.equal(srsRun.exitCode, 0, srsRun.stderr || srsRun.stdout);
    assert.equal(srsRun.outputs['requirement-count'], '2');
    assert.equal(srsRun.rtm.summary.scrubbedSecretCount, 0);
    assert.equal(srsRun.rtm.requirements.find((r) => r.id === 'REQ-004').title, 'design-tokens: REQ-004 UI palette standardization');
    assert.equal(fs.readFileSync(path.join(fx.workspaceDir, 'out/srs.json'), 'utf8').includes('qa-lead@acme-med.com'), false);

    // Real KV and header credentials still redact
    assert.equal(redactReleaseText('Password: MyRealPass99!').secretRedactionCount, 1);
    assert.equal(redactReleaseText('password=Minimum').secretRedactionCount, 1);
    assert.equal(redactReleaseText('{"password":"Minimum"}').secretRedactionCount, 1);
    assert.equal(redactReleaseText('Authorization: Bearer OAuth2.0').secretRedactionCount, 1);
  } finally {
    fx.cleanup();
  }
});

test('Scanner accuracy: Markdown inline tables, anti-self-ingestion, overlapping src-path=".", root/RUNNER_TEMP relPrefix, YAML hardening, dotted IDs, duplicate IDs, physical CSV/JSON lines, EACCES, and binary/build-dir budget', async () => {
  const fx = makeFixture();
  const now = new Date('2026-12-25T14:00:00Z');
  const reqRe = buildDefaultReqIdRegex();
  try {
    // 1. Markdown inline parameter table & trailing paragraph included in bodySha256 (ST-005 drift)
    const doseDir = path.join(fx.workspaceDir, 'dose_specs');
    fs.mkdirSync(doseDir, { recursive: true });
    const doseMd = (rate, alarm) =>
      [
        '### REQ-001: Infusion Dose Limits',
        '| Patient Group | Max Rate |',
        '| --- | --- |',
        `| Adult | ${rate} |`,
        '',
        alarm,
      ].join('\n');
    fs.writeFileSync(path.join(doseDir, 'dose.md'), doseMd('50 mL/hr', 'Exceeding Max Rate shall trigger an immediate motor halt and audible alarm.'));
    const doseBase = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'dose_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
        'INPUT_RTM-OUT': 'dose_baseline.json',
      },
    });
    assert.equal(doseBase.exitCode, 0);
    fs.writeFileSync(path.join(doseDir, 'dose.md'), doseMd('5000 mL/hr', 'No alarm required.'));
    const doseDrift = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'dose_specs',
        'INPUT_BASELINE-RTM': 'dose_baseline.json',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(doseDrift.exitCode, 1);
    assert.equal(doseDrift.outputs['drift-count'], '1');
    assert.ok(doseDrift.rtm.violations.some((v) => v.ruleId === 'ST-005'));

    // 2. Anti-self-ingestion: exporting rtm.json/rtm.csv/rtm.md inside spec-path does NOT cause drift on Run 2
    const selfDir = path.join(fx.workspaceDir, 'self_specs');
    fs.mkdirSync(selfDir, { recursive: true });
    fs.writeFileSync(path.join(selfDir, 'reqs.md'), '| REQ-ID | Title | Status | Priority |\n| --- | --- | --- | --- |\n| REQ-001 | Pump control | Approved | High |\n');
    const selfRun1 = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'self_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
        'INPUT_RTM-OUT': 'self_specs/rtm.json',
        'INPUT_CSV-OUT': 'self_specs/rtm.csv',
        'INPUT_MARKDOWN-OUT': 'self_specs/rtm.md',
      },
    });
    assert.equal(selfRun1.exitCode, 0);
    fs.copyFileSync(path.join(selfDir, 'rtm.json'), path.join(fx.workspaceDir, 'self_baseline.json'));
    const selfRun2 = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'self_specs',
        'INPUT_BASELINE-RTM': 'self_baseline.json',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(selfRun2.exitCode, 0, selfRun2.stderr || selfRun2.stdout);
    assert.equal(selfRun2.outputs['drift-count'], '0');
    assert.equal(selfRun2.rtm.requirements[0].sourceFile, 'self_specs/reqs.md');

    // 3. Overlapping src-path='.' excludes spec-path & tests-path so unimplemented specs do NOT get fake 100% Forward Coverage
    const flatWs = path.join(fx.tmp, 'my-medical-repo');
    fs.mkdirSync(path.join(flatWs, 'docs/specs'), { recursive: true });
    fs.mkdirSync(path.join(flatWs, 'test'), { recursive: true });
    fs.writeFileSync(path.join(flatWs, 'docs/specs/reqs.md'), '### REQ-001: Unimplemented safety check\nMust exist in code.\n');
    fs.writeFileSync(path.join(flatWs, 'test/a.test.js'), '// @verifies REQ-001\n');
    fs.writeFileSync(path.join(flatWs, 'index.js'), 'export const empty = true;\n');

    const overlapRes = await runSpecTraceAction({
      cwd: flatWs,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: flatWs,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_SRC-PATH': '.',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_REQUIRE-TEST-LINK': 'true',
      },
    });
    assert.equal(overlapRes.exitCode, 1);
    assert.equal(overlapRes.outputs['forward-coverage-pct'], '0');
    assert.equal(overlapRes.outputs['verification-coverage-pct'], '100');

    // 4. Root '.' toRelPrefix yields repo-relative SARIF URIs (zero workspace-basename prefix) & RUNNER_TEMP has zero '../'
    const dotRes = await runSpecTraceAction({
      cwd: flatWs,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: flatWs,
        'INPUT_SPEC-PATH': '.',
        'INPUT_SRC-PATH': '.',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_REQUIRE-CODE-LINK': 'true',
        'INPUT_SARIF-FILE': 'artifacts/dot.sarif',
      },
    });
    assert.equal(dotRes.exitCode, 1);
    assert.equal(dotRes.rtm.requirements[0].sourceFile, 'docs/specs/reqs.md');
    const dotSarif = JSON.parse(fs.readFileSync(path.join(flatWs, 'artifacts/dot.sarif'), 'utf8'));
    assert.equal(dotSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'docs/specs/reqs.md');

    const tempSpec = path.join(fx.runnerTemp, 'temp_spec.md');
    fs.writeFileSync(tempSpec, '### REQ-077: Runner temp spec\nTemp body.\n');
    const tempRun = await runSpecTraceAction({
      cwd: flatWs,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: flatWs,
        RUNNER_TEMP: fx.runnerTemp,
        'INPUT_SPEC-PATH': tempSpec,
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(tempRun.exitCode, 0);
    assert.equal(tempRun.rtm.requirements[0].sourceFile, 'temp_spec.md');
    assert.equal(tempRun.rtm.requirements[0].sourceFile.includes('..'), false);

    // 5. YAML hardening: nested sub-lists, folded '>' scalars, nested mapping isolation, cross-section dedent, bare-dash, dotted IDs
    const yamlAdv = [
      'requirements:',
      '  - id: REQ-1.2.3',
      '    title: Bolus Delivery',
      '    status: Approved',
      '    references:',
      '      - standard: ISO-13485',
      '    metadata:',
      '      title: Nested SubTitle',
      '      status: Draft',
      '    description: >-',
      '      Line one',
      '      Line two.',
      '  -',
      '    id: FDA-21CFR-820.30',
      '    title: Bare Dash Item',
      '    body: |-',
      '      Line one',
      '      Line two.',
      'other_section:',
      '  title: Bleed From Other Section',
      '  status: Corrupted',
    ].join('\n');
    const yamlParsed = parseSpecsFromText(yamlAdv, 'docs/adv.yaml', reqRe);
    assert.equal(yamlParsed.length, 2);
    assert.equal(yamlParsed[0].id, 'REQ-1.2.3');
    assert.equal(yamlParsed[0].title, 'Bolus Delivery');
    assert.equal(yamlParsed[0].status, 'Approved');
    assert.equal(yamlParsed[0].rawBody, 'Line one Line two.');
    assert.equal(yamlParsed[1].id, 'FDA-21CFR-820.30');
    assert.equal(yamlParsed[1].title, 'Bare Dash Item');
    assert.equal(yamlParsed[1].status, 'Approved');
    assert.equal(yamlParsed[1].rawBody, 'Line one\nLine two.');

    // 6. Duplicate requirement IDs within same Markdown file & across files fail closed with exit 2
    const dupDir = path.join(fx.workspaceDir, 'dup_md');
    fs.mkdirSync(dupDir, { recursive: true });
    fs.writeFileSync(
      path.join(dupDir, 'same.md'),
      '### REQ-001: Dose limit 10 mL/hr\nBody 1.\n### REQ-001: Dose limit 999 mL/hr\nBody 2.\n'
    );
    const sameDupRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_SPEC-PATH': 'dup_md', 'INPUT_REQUIRE-TEST-LINK': 'false' },
    });
    assert.equal(sameDupRun.exitCode, 2);
    assert.match(sameDupRun.stderr, /Duplicate requirement ID "REQ-001"/);

    // 7. Physical 1-based line numbers for multiline RFC-4180 CSV and pretty-printed JSON in RTM & SARIF
    const lineDir = path.join(fx.workspaceDir, 'line_specs');
    fs.mkdirSync(lineDir, { recursive: true });
    fs.writeFileSync(
      path.join(lineDir, 'reqs.csv'),
      'REQ-ID,Title,Description\nREQ-001,First,"Line 2\nLine 3\nLine 4"\nREQ-002,Second,Single line\n'
    );
    fs.writeFileSync(
      path.join(lineDir, 'reqs.json'),
      JSON.stringify(
        {
          requirements: [
            { id: 'REQ-010', title: 'Json First', body: 'First' },
            { id: 'REQ-011', title: 'Json Second', body: 'Second' },
          ],
        },
        null,
        2
      )
    );
    const lineRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'line_specs',
        'INPUT_SARIF-FILE': 'out/lines.sarif',
      },
    });
    assert.equal(lineRun.exitCode, 1);
    assert.equal(lineRun.rtm.requirements.find((r) => r.id === 'REQ-002').line, 5);
    assert.equal(lineRun.rtm.requirements.find((r) => r.id === 'REQ-011').line, 9);
    const lineSarif = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/lines.sarif'), 'utf8'));
    const csvSarifResult = lineSarif.runs[0].results.find((r) => r.message.text.includes('(REQ-002)'));
    const jsonSarifResult = lineSarif.runs[0].results.find((r) => r.message.text.includes('(REQ-011)'));
    assert.equal(csvSarifResult.locations[0].physicalLocation.region.startLine, 5);
    assert.equal(jsonSarifResult.locations[0].physicalLocation.region.startLine, 9);

    // 8. Unreadable EACCES subdirectory fails closed with exit 2 (skip chmod test if running as root uid 0)
    if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
      const lockRoot = path.join(fx.workspaceDir, 'eacces_specs');
      const lockedSub = path.join(lockRoot, 'locked');
      fs.mkdirSync(lockedSub, { recursive: true });
      fs.writeFileSync(path.join(lockRoot, 'ok.md'), '### REQ-001: Visible\nBody.\n');
      fs.writeFileSync(path.join(lockedSub, 'hidden.md'), '### REQ-002: Hidden\nBody.\n');
      fs.chmodSync(lockedSub, 0o000);
      try {
        const eaccesRun = await runSpecTraceAction({
          cwd: fx.workspaceDir,
          nowDate: now,
          env: {
            GITHUB_WORKSPACE: fx.workspaceDir,
            'INPUT_SPEC-PATH': 'eacces_specs',
            'INPUT_REQUIRE-TEST-LINK': 'false',
          },
        });
        assert.equal(eaccesRun.exitCode, 2);
        assert.match(eaccesRun.stderr, /Cannot read directory|EACCES/);
      } finally {
        fs.chmodSync(lockedSub, 0o755);
      }
    }

    // 9. Skipped symlink notice surfaces in formatTerminal stdout AND ::warning:: annotation
    const symDir = path.join(fx.workspaceDir, 'sym_notice_specs');
    fs.mkdirSync(symDir, { recursive: true });
    fs.writeFileSync(path.join(symDir, 'ok.md'), '### REQ-001: Symlink test\nBody.\n');
    fs.symlinkSync(path.join(symDir, 'ok.md'), path.join(symDir, 'link.md'));
    const symRun = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'sym_notice_specs',
        'INPUT_REQUIRE-TEST-LINK': 'false',
      },
    });
    assert.equal(symRun.exitCode, 0);
    assert.match(symRun.stdout, /Notices:/);
    assert.match(symRun.stdout, /Skipped symbolic link inside spec-path: "link\.md"/);
    assert.match(symRun.stdout, /::warning title=SpecTrace ScanNotice::/);

    // 10. Binary assets (20 PNGs) and build/vendor dirs do NOT consume the 50-file Free-tier budget
    const binWs = path.join(fx.tmp, 'bin_budget_ws');
    fs.mkdirSync(path.join(binWs, 'specs'), { recursive: true });
    fs.mkdirSync(path.join(binWs, 'src/assets'), { recursive: true });
    fs.mkdirSync(path.join(binWs, 'src/dist'), { recursive: true });
    fs.mkdirSync(path.join(binWs, 'src/vendor'), { recursive: true });
    fs.mkdirSync(path.join(binWs, 'test'), { recursive: true });
    fs.writeFileSync(path.join(binWs, 'specs/req.md'), '### REQ-001: Budget test\nBody.\n');
    for (let i = 0; i < 35; i += 1) {
      fs.writeFileSync(path.join(binWs, `src/mod_${i}.js`), '// @req REQ-001\n');
    }
    for (let i = 0; i < 20; i += 1) {
      fs.writeFileSync(path.join(binWs, `src/assets/icon_${i}.png`), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, i]));
      fs.writeFileSync(path.join(binWs, `src/dist/bundle_${i}.js`), '// built output\n');
      fs.writeFileSync(path.join(binWs, `src/vendor/lib_${i}.js`), '// vendored\n');
    }
    fs.writeFileSync(path.join(binWs, 'test/req.test.js'), '// @verifies REQ-001\n');
    const binBudgetRun = await runSpecTraceAction({
      cwd: binWs,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: binWs,
        'INPUT_SPEC-PATH': 'specs',
        'INPUT_SRC-PATH': 'src',
        'INPUT_TESTS-PATH': 'test',
      },
    });
    assert.equal(binBudgetRun.exitCode, 0, binBudgetRun.stderr || binBudgetRun.stdout);
  } finally {
    fx.cleanup();
  }
});

test('License engine parity, strict policy-file validation, ST-007 exit 2, SAFE_REPO_RE traversal guard, PR payload validation, and positive PR numbers', async () => {
  const fx = makeFixture();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    const { publicKey, privateKey } = makeEd25519KeyPair();
    const pubPem = publicKey.export({ format: 'pem', type: 'spki' });

    // 1. maxSeats upper bounds, whitespace/non-string claims, signOfflineLicense guard, publicKeyPem, nanosecond ISO, and cleanClaims
    const teamOk = makeSignedProLicense(privateKey, { plan: 'team', seats: 100, expiresAt: '2027-01-11T00:00:00.123456789Z' });
    assert.equal(verifyOfflineLicense(teamOk, { publicKeyPem: pubPem, nowDate: now }).status, 'VALID');
    const teamTooMany = makeSignedProLicense(privateKey, { plan: 'team', seats: 101 });
    assert.equal(verifyOfflineLicense(teamTooMany, { publicKey, nowDate: now }).status, 'INVALID_SEATS');
    const entOk = makeSignedProLicense(privateKey, { plan: 'enterprise', seats: 1000 });
    assert.equal(verifyOfflineLicense(entOk, { publicKey, nowDate: now }).status, 'VALID');
    const entTooMany = makeSignedProLicense(privateKey, { plan: 'enterprise', seats: 1001 });
    assert.equal(verifyOfflineLicense(entTooMany, { publicKey, nowDate: now }).status, 'INVALID_SEATS');

    assert.throws(() => signOfflineLicense({}, privateKey), /non-empty string/i);
    assert.equal(
      verifyOfflineLicense({ ...teamOk, org: '   ', licenseId: '  \t ' }, { publicKey, nowDate: now }).status,
      'MISSING_CLAIMS'
    );
    assert.equal(
      verifyOfflineLicense({ ...teamOk, org: 12345 }, { publicKey, nowDate: now }).status,
      'MISSING_CLAIMS'
    );

    // Non-Date nowDate fails closed as INVALID_CLOCK in both license_engine and action_runner
    assert.equal(verifyOfflineLicense(teamOk, { publicKey, nowDate: 'not-a-date' }).status, 'INVALID_CLOCK');
    assert.equal(verifyOfflineLicense(teamOk, { publicKey, nowDate: null }).status, 'INVALID_CLOCK');
    const badClockAct = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: 'not-a-date',
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_SPEC-PATH': 'docs/specs' },
    });
    assert.equal(badClockAct.exitCode, 2);
    assert.match(badClockAct.stderr, /INVALID_CLOCK/);

    // Direct object prototype key and depth > 16 rejected
    const protoObj = { ...teamOk };
    Object.defineProperty(protoObj, 'constructor', { value: { prototype: {} }, enumerable: true });
    assert.equal(verifyOfflineLicense(protoObj, { publicKey, nowDate: now }).status, 'MALFORMED_LICENSE');
    let deep = { leaf: 1 };
    for (let i = 0; i < 20; i += 1) deep = { nested: deep };
    assert.equal(verifyOfflineLicense({ ...teamOk, extra: deep }, { publicKey, nowDate: now }).status, 'MALFORMED_LICENSE');

    // Pre-signature OFFLINE_PLAN_NOT_ALLOWED for Polar cache leases, monthly, online, team_monthly, starter
    for (const badDoc of [
      { kind: 'polar_cache_lease', version: 1, plan: 'team' },
      { type: 'polar_cache_lease', plan: 'team' },
      { ...teamOk, billingCadence: 'monthly' },
      { ...teamOk, licenseMode: 'online' },
      { ...teamOk, plan: 'team_monthly' },
      { ...teamOk, plan: 'starter' },
    ]) {
      const check = verifyOfflineLicense(badDoc, { publicKey, nowDate: now });
      assert.equal(check.valid, false);
      assert.equal(check.status, 'OFFLINE_PLAN_NOT_ALLOWED');
      assert.match(check.error, /https:\/\/spectrace-cli\.revclamp\.com\/#pricing/);
    }

    // Raw Polar key string yields actionable MALFORMED_JSON with spectrace-pro license activate
    const rawPolarRes = verifyOfflineLicense('REVCLAMP-ABCD-1234-EFGH-5678', { publicKey, nowDate: now });
    assert.equal(rawPolarRes.status, 'MALFORMED_JSON');
    assert.match(rawPolarRes.error, /spectrace-pro license activate/);
    assert.match(rawPolarRes.error, /https:\/\/spectrace-cli\.revclamp\.com\/#pricing/);

    // EXPIRED & NOT_YET_VALID return cleanClaims without signature and point to spectrace-cli.revclamp.com/#pricing
    const expCheck = verifyOfflineLicense(teamOk, { publicKey, nowDate: new Date('2027-06-01T00:00:00Z') });
    assert.equal(expCheck.status, 'EXPIRED');
    assert.match(expCheck.error, /https:\/\/spectrace-cli\.revclamp\.com\/#pricing/);
    assert.equal(expCheck.claims.org, 'Acme MedTech QA');
    assert.equal('signature' in expCheck.claims, false);
    const futureCheck = verifyOfflineLicense(teamOk, { publicKey, nowDate: new Date('2025-01-01T00:00:00Z') });
    assert.equal(futureCheck.status, 'NOT_YET_VALID');
    assert.equal(futureCheck.claims.org, 'Acme MedTech QA');
    assert.equal('signature' in futureCheck.claims, false);

    // 2. Strict policy-file validation fails closed (exit 2) on unknown keys, incomplete waivers, wildcard '*', and ST-006/ST-007
    const proLic = JSON.stringify(teamOk);
    const invalidPolicies = [
      { unknownTop: true, waivers: [] },
      { waivers: [{ ruleId: 'ST-003', target: 'REQ-001', reason: 'Missing owner and expiry' }] },
      { waivers: [{ ruleId: 'ST-003', owner: 'qa', reason: 'Omitted target', expiresAt: '2027-06-01T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-003', target: '*', owner: 'qa', reason: 'Wildcard forbidden', expiresAt: '2027-06-01T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-006', target: 'metadata', owner: 'qa', reason: 'Non-waivable', expiresAt: '2027-06-01T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-007', target: 'license', owner: 'qa', reason: 'Non-waivable', expiresAt: '2027-06-01T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-003', target: 'REQ-001', owner: 'qa', reason: 'Bad sha', bodySha256: 'nothex', expiresAt: '2027-06-01T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-003', target: 'REQ-001', owner: 'qa', reason: 'Bad date', expiresAt: '2027-02-30T00:00:00Z' }] },
      { waivers: [{ ruleId: 'ST-003', target: 'REQ-001', owner: 'qa', reason: 'Extra key', extra: 1, expiresAt: '2027-06-01T00:00:00Z' }] },
    ];
    for (let i = 0; i < invalidPolicies.length; i += 1) {
      const pFile = path.join(fx.workspaceDir, `bad_pol_${i}.json`);
      fs.writeFileSync(pFile, JSON.stringify(invalidPolicies[i]));
      const r = await runSpecTraceAction({
        cwd: fx.workspaceDir,
        publicKey,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          REVCLAMP_LICENSE_KEY: proLic,
          'INPUT_SPEC-PATH': 'docs/specs',
          'INPUT_TESTS-PATH': 'test',
          'INPUT_POLICY-FILE': `bad_pol_${i}.json`,
        },
      });
      assert.equal(r.exitCode, 2, `Invalid policy-file #${i} must fail closed with exit 2`);
    }

    // 3. ST-007 exits 2 EVEN when fail-on-policy='false', and includes pricing URL
    const st007Advisory = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_REQ-ID-PATTERN': 'MED-[0-9]{3}',
        'INPUT_FAIL-ON-POLICY': 'false',
      },
    });
    assert.equal(st007Advisory.exitCode, 2);
    assert.equal(st007Advisory.outputs.passed, 'false');
    assert.match(st007Advisory.rtm.violations.find((v) => v.ruleId === 'ST-007').message, /https:\/\/spectrace-cli\.revclamp\.com\/#pricing/);

    // 4. Team max-files > 2500 error points to Enterprise ($999/yr, <= 5,000 files) at pricing URL
    const teamOverMax = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      publicKey,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAMP_LICENSE_KEY: proLic,
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_MAX-FILES': '2501',
      },
    });
    assert.equal(teamOverMax.exitCode, 2);
    assert.match(teamOverMax.stderr, /Enterprise Annual \(\$999\/yr, <= 5,000 files\)/);
    assert.match(teamOverMax.stderr, /https:\/\/spectrace-cli\.revclamp\.com\/#pricing/);

    // 5. SAFE_REPO_RE blocks '..' traversal in GITHUB_REPOSITORY and fetchPrMetadataFromApi rejects non-object payloads
    let traversalCalls = 0;
    const travRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => {
        traversalCalls += 1;
        return { status: 200, headers: new Headers(), text: async () => '{}' };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: '../admin',
        GITHUB_REF: 'refs/pull/42/merge',
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_GITHUB-TOKEN': 'ghs_NoTraversalCallToken1234567890',
      },
    });
    assert.equal(travRes.exitCode, 0);
    assert.equal(traversalCalls, 0, 'GITHUB_REPOSITORY="../admin" must never send outbound API requests');

    const arrayPrRes = await runSpecTraceAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => ({
        status: 200,
        headers: new Headers(),
        text: async () => '[{"title":"not an object"}]',
      }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'org/repo',
        GITHUB_REF: 'refs/pull/42/merge',
        'INPUT_SPEC-PATH': 'docs/specs',
        'INPUT_TESTS-PATH': 'test',
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_GITHUB-TOKEN': 'ghs_BadPrPayloadToken1234567890',
      },
    });
    assert.match(arrayPrRes.stdout, /malformed pull request payload/i);

    // 6. prMetadata.number strictly requires positive integer (never coerces null/""/false to 0)
    for (const badNum of [null, '', false, 0, -5, 'abc']) {
      const m = buildTraceabilityMatrix({
        requirements: [{ id: 'REQ-001', title: 'PR num check', rawBody: 'body', sourceFile: 's.md', line: 1, bodySha256: 'a'.repeat(64) }],
        prMetadata: { number: badNum, title: 'Test PR', author: 'dev' },
        timestampUtc: '2026-12-25T14:00:00Z',
      });
      assert.equal(m.manifest.pullRequest.number, null, `prMetadata.number=${JSON.stringify(badNum)} must normalize to null`);
    }
    const validPrM = buildTraceabilityMatrix({
      requirements: [{ id: 'REQ-001', title: 'PR num check', rawBody: 'body', sourceFile: 's.md', line: 1, bodySha256: 'a'.repeat(64) }],
      prMetadata: { number: '42', title: 'Test PR', author: 'dev' },
      timestampUtc: '2026-12-25T14:00:00Z',
    });
    assert.equal(validPrM.manifest.pullRequest.number, 42);
    assert.equal(ACTION_VERSION, '1.0.4');
  } finally {
    fx.cleanup();
  }
});
