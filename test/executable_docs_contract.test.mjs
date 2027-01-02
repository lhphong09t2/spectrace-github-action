import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ACTION_VERSION } from '../lib/action_runner.mjs';
import { formatSarif } from '../lib/rtm_engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function readRel(relPath) {
  return fs.readFileSync(path.join(rootDir, relPath), 'utf8');
}

function collectJsFiles(relDirs) {
  const out = [];
  for (const rel of relDirs) {
    const dir = path.join(rootDir, rel);
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && /\.(?:mjs|js|cjs)$/.test(entry.name)) out.push(full);
    }
  }
  return out;
}

function parseActionYml(yml) {
  const inputsSec = yml.match(/^inputs:\n([\s\S]*?)^outputs:/m)?.[1] || '';
  const outputsSec = yml.match(/^outputs:\n([\s\S]*?)^runs:/m)?.[1] || '';
  const mainEntry = yml.match(/^\s*main:\s*['"]?([^'"\n]+)['"]?/m)?.[1]?.trim() || '';
  const inputs = [];
  const defaults = {};
  const inputChunks = inputsSec.split(/\n(?=  [a-z0-9-]+:)/);
  for (const ch of inputChunks) {
    const name = ch.match(/^\s*([a-z0-9-]+):/)?.[1];
    if (!name) continue;
    inputs.push(name);
    const defMatch = ch.match(/^\s*default:\s*'([^']*)'/m);
    if (defMatch) defaults[name] = defMatch[1];
  }
  const outputs = [...outputsSec.matchAll(/^  ([a-z0-9-]+):/gm)].map((m) => m[1]);
  const exitDesc = outputsSec.match(/  exit-code:\n([\s\S]*?)(?=\n  [a-z0-9-]+:|$)/)?.[1] || '';
  return { inputs, defaults, outputs, exitDesc, mainEntry };
}

test('executable docs contract: action.yml inputs, defaults, outputs, and entrypoint match runtime', () => {
  const pkg = JSON.parse(readRel('package.json'));
  assert.match(pkg.scripts.test, /test\/\*\.test\.mjs/, 'npm test must include test/*.test.mjs');
  assert.equal(ACTION_VERSION, pkg.version, 'ACTION_VERSION must match package.json version');
  assert.equal(pkg.homepage, 'https://spectrace-cli.revclamp.com/', 'package.json homepage must point to spectrace-cli.revclamp.com');
  const defaultSarif = JSON.parse(formatSarif({ violations: [] }));
  assert.equal(defaultSarif.runs[0].tool.driver.version, pkg.version, 'formatSarif default version must match package.json');
  assert.equal(
    defaultSarif.runs[0].tool.driver.informationUri,
    'https://spectrace-cli.revclamp.com/',
    'SARIF informationUri must point to spectrace-cli.revclamp.com'
  );

  const yml = parseActionYml(readRel('action.yml'));
  assert.ok(yml.mainEntry && fs.existsSync(path.join(rootDir, yml.mainEntry)), `Missing runs.main: ${yml.mainEntry}`);
  assert.equal(yml.defaults['post-pr-comment'], 'false', 'post-pr-comment must default to false (zero egress)');
  assert.equal(yml.defaults['fetch-pr-metadata'], 'false', 'fetch-pr-metadata must default to false (zero egress)');

  const runtimeSrc = collectJsFiles(['lib', 'src']).map((f) => fs.readFileSync(f, 'utf8')).join('\n');
  for (const input of yml.inputs) {
    const envName = `INPUT_${input.toUpperCase().replace(/-/g, '_')}`;
    assert.ok(runtimeSrc.includes(input) || runtimeSrc.includes(envName), `Unused action.yml input: ${input}`);
  }
  for (const output of yml.outputs) {
    assert.ok(runtimeSrc.includes(output), `Unused action.yml output: ${output}`);
  }

  const readme = readRel('README.md');
  const withBlocks = [...readme.matchAll(/with:\n((?:[ \t]+[a-z0-9-]+:.*\n)+)/g)];
  for (const b of withBlocks) {
    for (const km of b[1].matchAll(/^[ \t]+([a-z0-9-]+):/gm)) {
      assert.ok(yml.inputs.includes(km[1]), `README.md with: references unknown input "${km[1]}"`);
    }
  }
  for (const m of readme.matchAll(/outputs\.([a-z0-9-]+)/g)) {
    assert.ok(yml.outputs.includes(m[1]), `README.md references unknown output "${m[1]}"`);
  }
  for (const input of yml.inputs) {
    assert.ok(readme.includes(`\`${input}\``), `README.md Inputs table missing action.yml input "${input}"`);
  }
  for (const output of yml.outputs) {
    assert.ok(readme.includes(`\`${output}\``), `README.md Outputs table missing action.yml output "${output}"`);
  }
  for (const line of readme.split('\n')) {
    const tm = line.match(/^\|\s*`([a-z0-9-]+)`\s*\|\s*[^|]*\|\s*`([^`]*)`/);
    if (tm && Object.hasOwn(yml.defaults, tm[1])) {
      const docDef = tm[2].replace(/^['"]|['"]$/g, '');
      if (docDef !== '(empty)' || yml.defaults[tm[1]] !== '') {
        assert.equal(docDef, yml.defaults[tm[1]], `Default mismatch for ${tm[1]}`);
      }
    }
  }
});

test('executable docs contract: exit codes, format flags, free-tier cap, and zero-egress claims match docs', () => {
  const runnerSrc = readRel('lib/action_runner.mjs');
  const ymlRaw = readRel('action.yml');
  const yml = parseActionYml(ymlRaw);
  const readme = readRel('README.md');
  const commercial = readRel('COMMERCIAL.md');
  const security = readRel('SECURITY.md');

  const freeCap = Number(runnerSrc.match(/export\s+const\s+FREE_MAX_FILES\s*=\s*(\d+)/)?.[1]);
  assert.equal(freeCap, 50);
  assert.ok(ymlRaw.includes(`default to ${freeCap} `), `action.yml must state default ${freeCap}`);
  assert.ok(commercial.includes(`above ${freeCap} scanned files`), `COMMERCIAL.md must match ${freeCap}-file boundary`);

  for (const code of ['0', '1', '2']) {
    assert.ok(yml.exitDesc.includes(code), `action.yml exit-code description missing ${code}`);
    assert.ok(readme.includes(`\`${code}\``), `README.md missing exit code ${code}`);
  }
  for (const fmt of ['sarif-file', 'markdown-out', 'csv-out']) {
    assert.ok(yml.inputs.includes(fmt), `action.yml missing format input ${fmt}`);
    assert.ok(readme.includes(fmt), `README.md missing format input ${fmt}`);
  }
  assert.ok(/0 bytes|zero[- ]egress/i.test(ymlRaw), 'action.yml must state zero-egress default');
  assert.ok(/zero[- ]egress/i.test(readme), 'README.md must state zero-egress default');

  for (const token of [
    '$399/yr',
    '$999/yr',
    'https://revclamp.com/apps',
    'https://spectrace-cli.revclamp.com/',
    'https://spectrace-cli.revclamp.com/#pricing',
    'spectrace-pro license activate',
  ]) {
    assert.ok(readme.includes(token), `README.md missing canonical pricing/link token: ${token}`);
    assert.ok(commercial.includes(token), `COMMERCIAL.md missing canonical pricing/link token: ${token}`);
  }
  for (const docToken of ['REVCLAMP_LICENSE_KEY', 'REVCLAVE_LICENSE_KEY', '"waivers"', '"ruleId"', '"expiresAt"', '"bodySha256"']) {
    assert.ok(readme.includes(docToken), `README.md missing required docs token: ${docToken}`);
  }
  assert.ok(security.includes('security@apps.revclamp.com'), 'SECURITY.md must direct vulnerability reports to security@apps.revclamp.com');
  assert.equal(security.includes('support@apps.revclamp.com'), false, 'SECURITY.md must not list support@apps.revclamp.com');
});
