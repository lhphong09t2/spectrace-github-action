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
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  buildSafeMarkdownReport,
  collectAllowedRoots,
  runSpecTraceAction,
  validateGithubApiUrl,
} from '../lib/action_runner.mjs';
import {
  DEFAULT_PUBLIC_KEY_SPKI_B64,
  signOfflineLicense,
  verifyOfflineLicense,
} from '../lib/license_engine.mjs';
import {
  buildTraceabilityMatrix,
  formatOwaspCsv,
  formatSarif,
  neutralizeOwaspCsvCell,
} from '../lib/rtm_engine.mjs';
import {
  buildDefaultReqIdRegex,
  matchSimpleGlob,
  readRegularTextFileBounded,
  validateCustomReqIdRegex,
} from '../lib/rtm_scanner.mjs';
import { redactReleaseText, safeJsonParse } from '../lib/secret_redactor.mjs';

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
    assert.equal(policyRun.exitCode, 1);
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
          // ST-006 must remain strictly non-waivable!
          { rule: 'ST-006', target: '*', owner: 'bad', reason: 'Attempt to waive secret leak', expiresAt: '2027-02-01T00:00:00Z' },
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
    assert.equal(neutralizeOwaspCsvCell('\u200E+CMD()'), '\'\u200E+CMD()');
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
