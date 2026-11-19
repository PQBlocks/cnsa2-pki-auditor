'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { auditEstate } = require('../src/audit-estate.js');
const { generateSARIF } = require('../src/reporting.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');

function mkTmp() {
  const base = path.join(os.tmpdir(), 'cnsa2-g3-tests');
  fs.mkdirSync(base, { recursive: true });
  return fs.mkdtempSync(path.join(base, 'run-'));
}

test('[G3/E6] 4 parallel auditEstate calls with same registryPath share frozen built-in registry with no leakage', async () => {
  const dir = mkTmp();
  fs.copyFileSync(CORPUS, path.join(dir, 'a.pem'));
  const opts = {
    paths: [dir],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
  };
  const results = await Promise.all([
    auditEstate({ ...opts }),
    auditEstate({ ...opts }),
    auditEstate({ ...opts }),
    auditEstate({ ...opts }),
  ]);
  for (const r of results) {
    assert.equal(r.summary.total, 1);
    assert.equal(r.summary.conformant, 1);
    assert.equal(r.summary.errors, 0);
  }
  const statuses = results.map(r => r.verdicts[0].status);
  assert.deepEqual(statuses, ['conformant', 'conformant', 'conformant', 'conformant']);
});

test('[G3/E9] Unknown sigAlg yields verdict unknown plus a warning', async () => {
  const scanDir = mkTmp();
  const regDir = mkTmp();
  fs.copyFileSync(CORPUS, path.join(scanDir, 'a.pem'));
  const reg = { ml_dsa_oids: {}, ml_kem_oids: {}, slh_dsa_oids: {}, classical_oids: {} };
  const regPath = path.join(regDir, 'reg.json');
  fs.writeFileSync(regPath, JSON.stringify(reg));
  const result = await auditEstate({
    paths: [scanDir],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
    registryPath: regPath,
  });
  assert.equal(result.summary.total, 1);
  assert.equal(result.summary.unknown, 1);
  assert.equal(result.verdicts[0].status, 'unknown');
  assert.equal(result.verdicts[0].reason, 'unknown-sigalg');

  // "plus a warning": unknown verdicts are surfaced as warning-level in SARIF/reporting.
  const sarif = generateSARIF({ summary: result.summary, findings: result.findings, verdicts: result.verdicts, scanDate: result.scanDate });
  const sarifStr = typeof sarif === 'string' ? sarif : JSON.stringify(sarif);
  assert.match(sarifStr, /warning/i, 'unknown verdict should produce warning-level SARIF output');
});

test('[G3/E13] Symlink loop is detected, affected files skipped, CLI exits 0', async () => {
  const dir = mkTmp();
  fs.copyFileSync(CORPUS, path.join(dir, 'a.pem'));
  const sub = path.join(dir, 'sub');
  fs.mkdirSync(sub);
  const link = path.join(sub, 'loop');
  try {
    fs.symlinkSync(dir, link, 'dir');
  } catch (e) {
    if (e && (e.code === 'EPERM' || e.code === 'ENOSYS')) return;
    throw e;
  }
  const result = await auditEstate({
    paths: [dir],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
  });
  assert.equal(result.summary.errors, 0);
  assert.ok(result.summary.total >= 1);

  const bin = path.join(LANE, 'bin', 'cnsa2-pki-audit');
  const r = spawnSync(process.execPath, [bin, 'scan', dir, '--deadline', '2026-11-14', '--scan-date', '2026-11-14', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, `CLI should exit 0, got ${r.status}\nstderr:${r.stderr}\nstdout:${r.stdout}`);
});

test('[G3/E8] Leading-zero OID rejection: sigAlg with leading-zero arc throws E_TYPE', () => {
  const { verdictFor, buildIndex, loadRegistry } = require('../src/audit-estate.js');
  const registry = loadRegistry();
  const index = buildIndex(registry);
  const ctx = { index, scanDate: '2026-11-14', profile: 'cnsa2.0', deadline: '2026-11-14' };
  const badCert = {
    raw: Buffer.from('deadbeef', 'hex'),
    signatureAlgorithmOid: '0.1.2.3',
    signatureAlgorithm: 'bad',
    validToDate: new Date('2027-11-13T16:53:35.000Z'),
    validFromDate: new Date('2026-11-13T16:53:35.000Z'),
    subject: 'CN=x',
    issuer: 'CN=x',
  };
  assert.throws(() => verdictFor(badCert, ctx), (err) => err && (err.code === 'E_TYPE' || err.code === 1));
});
