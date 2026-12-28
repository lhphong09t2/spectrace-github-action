import test from 'node:test';
import assert from 'node:assert/strict';

import { redactReleaseText, safeJsonParse } from '../lib/secret_redactor.mjs';
import { neutralizeOwaspCsvCell, stripC0AndLoneSurrogates } from '../lib/rtm_engine.mjs';
import { parseSpecsFromText, buildDefaultReqIdRegex } from '../lib/rtm_scanner.mjs';

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PEM_HDR_RSA = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_RSA = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_CERT = ['-----', 'END ', 'CERTIFICATE-----'].join('');
const FAKE_GH = ['gh', 'p_', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ012345'].join('');
const FAKE_AWS = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
const NOISE = [
  '', ' ', '\t', '\r', '\n', '\r\n', '\u200B', '\u200F', '\uFEFF', '\u034F', '\u180E',
  '\x00', '\x07', '\x1B', '\x7F', '\u0085', '\u009B', '\uD800', '\uDC00',
];
const TRIGGERS = ['=', '+', '-', '@', '|', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20', '\uFF5C'];
const VISIBLE_TRIGGER_RE =
  /^(?:[\s\p{Cf}\u0000-\u001F\u007F-\u009F\u034F\u180E]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF])*[=+\-@|\t\r\uFF1D\uFF0B\uFF0D\uFF20\uFF5C]/u;

test('fuzz: OWASP CSV neutralization blocks DEL/C1/surrogate/bidi bypasses (750 seeded cases)', () => {
  const rng = makeRng(0x5ec71001);
  const t0 = performance.now();

  for (const s of ['\x7f=1+1', '\u0085=CMD()', '\u009b@SUM(A1)', '\uD800=1+1', '\u200F\u200B\n\u200F\u200B', '\u200B\tfoo']) {
    const out = neutralizeOwaspCsvCell(s);
    assert.equal(out.startsWith("'") || !VISIBLE_TRIGGER_RE.test(out), true, `Bypass: ${JSON.stringify(s)} -> ${JSON.stringify(out)}`);
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(stripC0AndLoneSurrogates(s)), false);
  }

  for (let i = 0; i < 750; i += 1) {
    const n1 = NOISE[Math.floor(rng() * NOISE.length)];
    const n2 = NOISE[Math.floor(rng() * NOISE.length)];
    const trig = TRIGGERS[Math.floor(rng() * TRIGGERS.length)];
    const raw = `${n1}${n2}${trig}SUM(A1)`;
    const out = neutralizeOwaspCsvCell(raw);
    assert.equal(out.startsWith("'") || !VISIBLE_TRIGGER_RE.test(out), true, `Bypass: ${JSON.stringify(raw)} -> ${JSON.stringify(out)}`);
  }
  assert.ok(performance.now() - t0 < 250);
});

test('fuzz: redactReleaseText resists spoofed END markers and 100 KB unclosed PEM; parseSpecsFromText handles malformed JSON', () => {
  const rng = makeRng(0x5ec71002);
  const t0 = performance.now();

  const spoofed = `${PEM_HDR_RSA}\nMIIEpAIBAAKCAQEASECRET1\n${PEM_END_CERT}\nMIIEpAIBAAKCAQEA_LEAKED_KEY_BODY\n${PEM_END_RSA}`;
  const res = redactReleaseText(spoofed);
  assert.equal(res.redactedText.includes('LEAKED_KEY_BODY'), false);
  assert.equal(res.redactedText.includes('SECRET1'), false);

  const pBeg = ['-----', 'BEGIN ', 'PRIVATE ', 'KEY-----'].join('');
  const pEnd = ['-----', 'END ', 'PRIVATE ', 'KEY-----'].join('');
  const adj = `${pBeg}\nFIRST_KEY_SECRET\n${pEnd} ${pBeg}\nSECOND_KEY_LEAK\n${pEnd}`;
  const adjRes = redactReleaseText(adj);
  assert.equal(adjRes.redactedText.includes('FIRST_KEY_SECRET'), false);
  assert.equal(adjRes.redactedText.includes('SECOND_KEY_LEAK'), false);
  assert.equal(adjRes.redactionCount, 2);

  const unclosed100k = `${PEM_HDR_RSA} `.repeat(4000);
  const t1 = performance.now();
  assert.ok(redactReleaseText(unclosed100k).redactedText.includes('[REDACTED_PRIVATE_KEY]'));
  assert.ok(performance.now() - t1 < 50);

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const r = redactReleaseText(`${n}REQ-${i} ${FAKE_GH} ${FAKE_AWS}`);
    assert.equal(r.redactedText.includes(FAKE_GH), false);
    assert.equal(r.redactedText.includes(FAKE_AWS), false);
  }

  const reqRe = buildDefaultReqIdRegex();
  for (const badJson of ['{', '{"requirements":[', '', 'not json at all', '{"__proto__":{"polluted":true}}']) {
    assert.doesNotThrow(() => parseSpecsFromText(badJson, 'specs/broken.json', reqRe));
  }
  assert.equal(({}).polluted, undefined);
  const parsed = safeJsonParse('{"ok":true,"__proto__":{"polluted":true}}');
  assert.equal(parsed.ok, true);
  assert.equal(({}).polluted, undefined);
  assert.ok(performance.now() - t0 < 250);
});
