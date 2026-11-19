'use strict';

// S11 — [S7] nine named exports + subpath exports (spec §1 Public API; S11 slice row)
//
// Contract under test:
//   - src/index.js exports exactly the nine spec §1 Public API functions,
//     each typeof 'function', and nothing else;
//   - every subpath in package.json "exports" resolves and loads;
//   - lib/index.js (the dev shim) re-exports the same nine;
//   - parsePEM / parseDER return ParsedCert with real field values;
//   - verifyCertificate(golden self-signed ML-DSA-87) -> valid === true,
//     verdict.status 'conformant'; expired-as-of pins flip it (§1.6);
//   - buildReport returns the structural AuditReport subtype.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');
const corpusPem = fs.readFileSync(CORPUS, 'utf8');

const NINE = [
  'auditEstate', 'auditStream', 'verifyCertificate', 'loadRegistry',
  'buildReport', 'generateSARIF', 'generateCBOM', 'parsePEM', 'parseDER',
];

test('[S11] src/index.js exports exactly the nine spec §1 functions, all typeof function', () => {
  const api = require('../src/index.js');
  assert.deepEqual(Object.keys(api).sort(), [...NINE].sort(), 'exactly nine named exports, no more');
  for (const name of NINE) {
    assert.equal(typeof api[name], 'function', `${name} is a function`);
  }
});

test('[S11] lib/index.js dev shim re-exports the same nine functions', () => {
  const api = require('../lib/index.js');
  assert.deepEqual(Object.keys(api).sort(), [...NINE].sort());
  for (const name of NINE) assert.equal(typeof api[name], 'function');
});

test('[S11] every subpath in package.json "exports" resolves and loads', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(LANE, 'package.json'), 'utf8'));
  assert.ok(pkg.exports && typeof pkg.exports === 'object', 'package.json has an exports map');
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    if (subpath === './package.json') continue;
    const resolved = path.join(LANE, target);
    assert.ok(fs.existsSync(resolved), `${subpath} -> ${target} exists`);
    const mod = require(resolved);
    assert.ok(mod && typeof mod === 'object', `${subpath} loads`);
  }
});

test('[S11] parsePEM returns a real ParsedCert for the golden corpus cert', () => {
  const { parsePEM } = require('../src/index.js');
  const cert = parsePEM(corpusPem);
  assert.equal(cert.subject, 'CN=test-auditor-cert');
  assert.equal(cert.issuer, 'CN=test-auditor-cert');
  assert.equal(cert.sigAlgOid, '2.16.840.1.101.3.4.3.19');
  assert.equal(cert.keyAlgOid, '2.16.840.1.101.3.4.3.19', 'SPKI algorithm OID matches openssl asn1parse');
  assert.equal(cert.isSelfSigned, true);
  assert.match(cert.notBefore, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.match(cert.notAfter, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.ok(cert.der.length > 1000, 'ML-DSA-87 DER is large');
});

test('[S11] parseDER(Buffer) and parseDER(base64 string) both parse the golden cert', () => {
  const { parseDER } = require('../src/index.js');
  const { pemToDer } = require('../src/serialization.js');
  const der = pemToDer(corpusPem);
  const a = parseDER(der);
  const b = parseDER(der.toString('base64'));
  assert.equal(a.sigAlgOid, '2.16.840.1.101.3.4.3.19');
  assert.equal(b.sigAlgOid, '2.16.840.1.101.3.4.3.19');
  assert.equal(a.subject, b.subject);
  assert.deepEqual([...a.der], [...b.der]);
});

test('[S11] parsePEM/parseDER throw E_TYPE on garbage', () => {
  const { parsePEM, parseDER } = require('../src/index.js');
  for (const bad of ['not a pem', '', '   ', 42, null]) {
    assert.throws(() => parsePEM(bad), (e) => e && e.code === 'E_TYPE');
  }
  for (const bad of ['!!!base64-!!!', '', 42, null]) {
    assert.throws(() => parseDER(bad), (e) => e && e.code === 'E_TYPE');
  }
});

test('[S11] verifyCertificate(golden ML-DSA-87) is valid and conformant', () => {
  const { verifyCertificate } = require('../src/index.js');
  const { valid, verdict } = verifyCertificate(corpusPem, { scanDate: '2026-11-14' });
  assert.equal(valid, true);
  assert.equal(verdict.status, 'conformant');
  assert.equal(verdict.evidence.signatureOid, '2.16.840.1.101.3.4.3.19');
});

test('[S11] verifyCertificate pinned past expiry flips to disallowed/expired (§1.6)', () => {
  const { verifyCertificate } = require('../src/index.js');
  const { valid, verdict } = verifyCertificate(corpusPem, { scanDate: '2027-11-14' });
  assert.equal(verdict.status, 'disallowed');
  assert.equal(verdict.reason, 'expired');
  assert.equal(valid, false);
});

test('[S11] verifyCertificate throws E_TYPE on garbage input', () => {
  const { verifyCertificate } = require('../src/index.js');
  assert.throws(() => verifyCertificate('garbage', {}), (e) => e && e.code === 'E_TYPE');
  assert.throws(() => verifyCertificate(corpusPem, null), (e) => e && e.code === 'E_TYPE');
});

test('[S11] buildReport returns the AuditReport subtype and validates its inputs', () => {
  const { buildReport } = require('../src/index.js');
  const summary = { total: 1, conformant: 1, due: 0, deprecated: 0, disallowed: 0, unknown: 0, outOfScope: 0, skipped: 0, duplicates: 0, errors: 0 };
  const findings = [{ oid: '2.16.840.1.101.3.4.3.19', surface: 'strong', deadline: '2026-11-14', signed: false }];
  const report = buildReport(summary, findings);
  assert.deepEqual(Object.keys(report).sort(), ['findings', 'summary']);
  assert.equal(report.summary.total, 1);
  assert.equal(report.findings.length, 1);
  assert.throws(() => buildReport({ ...summary, total: 'one' }, findings), (e) => e && e.code === 'E_TYPE');
  assert.throws(() => buildReport(null, findings), (e) => e && e.code === 'E_TYPE');
  assert.throws(() => buildReport(summary, 'not-an-array'), (e) => e && e.code === 'E_TYPE');
});
