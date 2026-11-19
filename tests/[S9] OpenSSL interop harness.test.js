'use strict';

/**
 * S19: [S9] OpenSSL interop harness
 * - scripts/interop.js walks brief/golden-vectors/, runs the in-repo auditor
 *   (src/) on every PEM file, extracts the incumbent's view with
 *   `openssl x509 -noout -text` (plus `-nameopt ...,oid` for DN attribute OIDs,
 *   documented in the report because -text itself prints no attribute OIDs),
 *   and compares: subject OIDs, validity window, signature algorithm.
 * - Every disagreement is itemized as a finding (spec R12), never dropped.
 * - The run writes verification/interop-<date>.md.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const GOLDEN = path.join(ROOT, 'brief', 'golden-vectors');
const CORPUS = path.join(GOLDEN, 'valid-corpus.pem');
const CSR = path.join(GOLDEN, 'mldsa87.csr');
const KEY = path.join(GOLDEN, 'mldsa87.key');
const INTEROP = path.join(ROOT, 'scripts', 'interop.js');

// TMPDIR in this environment points at a non-writable location; fall back to
// the approved scratch root when os.tmpdir() is unusable.
const TMP_ROOT = fs.existsSync('/tmp/opencode') ? '/tmp/opencode' : os.tmpdir();

const interop = require(INTEROP);

const PINNED = { scanDate: '2026-11-14', deadline: '2026-12-31' };

test('[S19] collectPemFiles finds exactly the PEM-armored files, sorted', () => {
  const files = interop.collectPemFiles(GOLDEN).map((f) => path.basename(f));
  assert.deepEqual(files, ['mldsa87.csr', 'mldsa87.key', 'valid-corpus.pem']);
});

test('[S19] collectPemFiles rejects a missing directory with code E_TYPE', () => {
  assert.throws(
    () => interop.collectPemFiles(path.join(GOLDEN, 'does-not-exist')),
    (err) => err.code === 'E_TYPE',
  );
});

test('[S19] parseOpensslText extracts signatureAlgorithm, subject, issuer and the validity window', () => {
  const out = execFileSync('openssl', ['x509', '-in', CORPUS, '-noout', '-text'], { encoding: 'utf8' });
  const parsed = interop.parseOpensslText(out);
  assert.equal(parsed.signatureAlgorithm, 'ML-DSA-87');
  assert.equal(parsed.subject, 'CN=test-auditor-cert');
  assert.equal(parsed.issuer, 'CN=test-auditor-cert');
  assert.equal(parsed.notBefore, '2026-11-13T16:53:35.000Z');
  assert.equal(parsed.notAfter, '2027-11-13T16:53:35.000Z');
});

test('[S19] parseOpensslDn maps common DN short names to dotted OIDs', () => {
  assert.equal(interop.dnToOidForm('CN=test-auditor-cert'), '2.5.4.3=test-auditor-cert');
  assert.equal(
    interop.dnToOidForm('CN=a,O=b,OU=c,C=d'),
    '2.5.4.3=a,2.5.4.10=b,2.5.4.11=c,2.5.4.6=d',
  );
  assert.throws(() => interop.dnToOidForm('UNKNOWNTYPE=x'), /unmappable/);
});

test('[S19] parseOpensslOidSubject turns -nameopt oid output into the same dotted form', () => {
  const out = execFileSync(
    'openssl',
    ['x509', '-in', CORPUS, '-noout', '-subject', '-nameopt', 'RFC2253,sep_comma_plus_space,oid'],
    { encoding: 'utf8' },
  );
  assert.equal(interop.parseOpensslOidSubject(out), '2.5.4.3=test-auditor-cert');
});

test('[S19] diffEvidence reports no disagreements for the golden corpus field set', () => {
  const out = execFileSync('openssl', ['x509', '-in', CORPUS, '-noout', '-text'], { encoding: 'utf8' });
  const openssl = interop.parseOpensslText(out);
  const auditorEvidence = {
    signatureAlgorithm: 'ML-DSA-87',
    subject: 'CN=test-auditor-cert',
    notBefore: '2026-11-13T16:53:35.000Z',
    notAfter: '2027-11-13T16:53:35.000Z',
  };
  const subjectOid = execFileSync(
    'openssl',
    ['x509', '-in', CORPUS, '-noout', '-subject', '-nameopt', 'RFC2253,sep_comma_plus_space,oid'],
    { encoding: 'utf8' },
  );
  openssl.subjectOid = interop.parseOpensslOidSubject(subjectOid);
  const disagreements = interop.diffEvidence(auditorEvidence, openssl);
  assert.deepEqual(disagreements, []);
});

test('[S19] diffEvidence itemizes every disagreement as a finding (R12)', () => {
  const openssl = {
    signatureAlgorithm: 'ML-DSA-87',
    subject: 'CN=test-auditor-cert',
    subjectOid: '2.5.4.3=test-auditor-cert',
    notBefore: '2026-11-13T16:53:35.000Z',
    notAfter: '2027-11-13T16:53:35.000Z',
  };
  const auditorEvidence = {
    signatureAlgorithm: 'RSA',
    subject: 'CN=someone-else',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: '2028-01-01T00:00:00.000Z',
  };
  const findings = interop.diffEvidence(auditorEvidence, openssl);
  assert.equal(findings.length, 5);
  assert.deepEqual(
    findings.map((f) => f.field).sort(),
    ['notAfter', 'notBefore', 'signatureAlgorithm', 'subject', 'subjectOids'],
  );
  for (const f of findings) {
    assert.equal(typeof f.auditor, 'string');
    assert.equal(typeof f.openssl, 'string');
    assert.ok(f.detail.length > 0, 'each finding carries a detail message');
  }
});

test('[S19] comparePem: golden cert yields agreement, no findings', async () => {
  const result = await interop.comparePem(CORPUS, PINNED);
  assert.equal(result.auditor.outcome, 'verdict');
  assert.equal(result.auditor.verdict.status, 'conformant');
  assert.equal(result.openssl.ok, true);
  assert.deepEqual(result.disagreements, []);
  assert.ok(result.agreements.length >= 3);
});

test('[S19] comparePem: CSR and private key are rejected by both tools (agreement, no finding)', async () => {
  for (const file of [CSR, KEY]) {
    const result = await interop.comparePem(file, PINNED);
    assert.equal(result.auditor.outcome, 'skipped', `${path.basename(file)} must be skipped by the auditor`);
    assert.equal(result.openssl.ok, false, `${path.basename(file)} must fail openssl x509`);
    assert.deepEqual(result.disagreements, []);
    assert.equal(result.agreement, 'both-reject');
  }
});

test('[S19] runInterop writes verification/interop-<date>.md itemizing disagreements', async () => {
  const out = path.join(fs.mkdtempSync(path.join(TMP_ROOT, 'interop-')), 'interop-test.md');
  const { result, reportPath } = await interop.runInterop({
    directory: GOLDEN,
    ...PINNED,
    out,
  });
  assert.equal(reportPath, out);
  const report = fs.readFileSync(out, 'utf8');
  assert.match(report, /# OpenSSL interop report/);
  assert.match(report, /valid-corpus\.pem/);
  assert.match(report, /mldsa87\.csr/);
  assert.match(report, /mldsa87\.key/);
  assert.match(report, /openssl x509 -in .* -noout -text/);
  assert.equal(result.summary.files, 3);
  assert.equal(result.summary.certsCompared, 1);
  assert.equal(result.summary.disagreements, 0);
  assert.match(report, /0 disagreement/);
});

test('[S19] runInterop rejects a missing directory with code E_TYPE', async () => {
  await assert.rejects(
    () => interop.runInterop({ directory: path.join(GOLDEN, 'nope'), ...PINNED }),
    (err) => err.code === 'E_TYPE',
  );
});
