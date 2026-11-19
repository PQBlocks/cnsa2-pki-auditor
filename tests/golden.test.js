'use strict';

// Golden-truth tests for the estate classifier (spec §1, §6 worked example).
// The corpus is the vendored, published golden vector — never generated here.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { auditEstate } = require('../src/audit-estate.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');
const KEY = path.join(LANE, 'brief', 'golden-vectors', 'mldsa87.key');

function tmpBase() {
  const base = process.env.TMPDIR || os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  return base;
}

test('[golden] worked example: valid-corpus.pem yields conformant === 1, errors === 0', async () => {
  const result = await auditEstate({
    paths: [CORPUS],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
  });

  assert.equal(result.summary.total, 1, 'exactly one certificate is evaluated');
  assert.equal(result.summary.conformant, 1, 'the ML-DSA-87 certificate meets the CNSA 2.0 floor');
  assert.equal(result.summary.errors, 0, 'a parseable, in-date certificate is not an error');
  assert.equal(result.summary.skipped, 0);
  assert.equal(result.scanDate, '2026-11-14', 'scanDate is echoed as the as-of day');
});

test('[golden] the verdict names the FIPS 204 OID and a category-5 signature', async () => {
  const result = await auditEstate({
    paths: [CORPUS],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
  });

  const [verdict] = result.verdicts;
  assert.equal(verdict.status, 'conformant');
  assert.equal(verdict.evidence.signatureOid, '2.16.840.1.101.3.4.3.19', 'ML-DSA-87 OID');
  assert.equal(verdict.evidence.category, 5);
  assert.equal(verdict.timestamp, '2026-11-14');
  assert.match(verdict.evidence.sha256, /^[0-9a-f]{64}$/);
});

test('[golden] E2: non-certificate files are skipped, valid ones still evaluated', async () => {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-e2-'));
  try {
    fs.writeFileSync(path.join(dir, 'good.pem'), fs.readFileSync(CORPUS, 'utf8'));
    fs.writeFileSync(path.join(dir, 'junk.txt'), 'not a certificate');
    fs.writeFileSync(path.join(dir, 'private-key.pem'), fs.readFileSync(KEY, 'utf8'));

    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14', scanDate: '2026-11-14' });
    assert.equal(result.summary.skipped, 2, 'the junk file and the private key are skipped');
    assert.equal(result.summary.total, 1, 'the valid certificate is still evaluated');
    assert.equal(result.summary.conformant, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[golden] E12: DER-identical certificates are deduplicated', async () => {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-e12-'));
  try {
    const pem = fs.readFileSync(CORPUS, 'utf8');
    fs.writeFileSync(path.join(dir, 'a.pem'), pem);
    fs.writeFileSync(path.join(dir, 'b.pem'), pem);

    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14', scanDate: '2026-11-14' });
    assert.equal(result.summary.duplicates, 1, 'the second DER-identical copy is counted once');
    assert.equal(result.summary.total, 1, 'duplicates are excluded from evaluation');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[golden] E10: an empty pkcs12Password is rejected with E_TYPE', async () => {
  await assert.rejects(
    () => auditEstate({ paths: [], deadline: '2026-11-14', pkcs12Password: '' }),
    (err) => err.code === 'E_TYPE',
    'empty string password must raise E_TYPE'
  );
});

test('[golden] E22: a missing deadline is rejected with E_TYPE', async () => {
  await assert.rejects(
    () => auditEstate({}),
    (err) => err.code === 'E_TYPE'
  );
});
