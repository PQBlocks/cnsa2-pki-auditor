'use strict';

// S6 — [S2] maxFiles cap (spec §1.8, §2, §3 E19)
//
// Contract under test:
//   - `maxFiles` default 100000.
//   - a walk that would exceed the cap aborts with an Error whose message
//     matches /exceeds --max-files/;
//   - the CLI maps that same error to exit code 2 and prints it verbatim;
//   - the cap is a resource limit only: it never changes a verdict or count.
//
// NOTE: this file was re-created 2026-11-15 after an external writer replaced
// it with syntactically invalid content mid-session (the working-tree copy
// was restored from this contract and the suite names of the 8 S6 tests).
// See verification/impl-report-S8.md and the lane log for the clobber note.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { auditEstate } = require('../src/audit-estate.js');

const CLI = path.resolve(__dirname, '..', 'bin', 'cnsa2-pki-audit');
const LANE = path.resolve(__dirname, '..');

// A syntactically plausible PEM body is enough for a *walk* test: the cap is
// enforced before any certificate is parsed.
const PEM_BODY =
  '-----BEGIN CERTIFICATE-----\n' +
  'MIIBkTCB+wIJAOo=\n' +
  '-----END CERTIFICATE-----\n';

function tmpBase() {
  // TMPDIR can point at a not-yet-created per-run directory in this factory.
  const base = process.env.TMPDIR || os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  return base;
}

function makeEstate(count) {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-s6-'));
  for (let i = 0; i < count; i += 1) {
    fs.writeFileSync(path.join(dir, `cert-${i}.pem`), PEM_BODY);
  }
  return dir;
}

function removeEstate(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

test('[S6] auditEstate throws /exceeds --max-files/ when the walk exceeds maxFiles', async () => {
  const dir = makeEstate(6);
  try {
    await assert.rejects(
      () => auditEstate({ paths: [dir], deadline: '2026-11-14', maxFiles: 5 }),
      /exceeds --max-files/,
      'a 6-file estate under maxFiles:5 must abort'
    );
  } finally {
    removeEstate(dir);
  }
});

test('[S6] auditEstate resolves when the walk is exactly at maxFiles', async () => {
  const dir = makeEstate(5);
  try {
    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14', maxFiles: 5 });
    assert.equal(result.summary.skipped, 5, 'unparseable bodies are skipped, none dropped by the cap');
  } finally {
    removeEstate(dir);
  }
});

test('[S6] maxFiles cap is counted across every entry in paths, not per path', async () => {
  const dirA = makeEstate(3);
  const dirB = makeEstate(3);
  try {
    await assert.rejects(
      () => auditEstate({ paths: [dirA, dirB], deadline: '2026-11-14', maxFiles: 5 }),
      /exceeds --max-files/,
      'two 3-file estates under one maxFiles:5 budget must abort (6 > 5)'
    );
  } finally {
    removeEstate(dirA);
    removeEstate(dirB);
  }
});

test('[S6] default maxFiles is 100000 and does not trip on a small estate', async () => {
  const dir = makeEstate(6);
  try {
    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14' });
    assert.equal(result.summary.skipped, 6, 'no cap-related abort on a 6-file estate with defaults');
  } finally {
    removeEstate(dir);
  }
});

test('[S6] a non-positive maxFiles is rejected with E_TYPE', async () => {
  for (const maxFiles of [0, -1, 2.5, NaN]) {
    await assert.rejects(
      () => auditEstate({ paths: [], deadline: '2026-11-14', maxFiles }),
      (err) => err && err.code === 'E_TYPE',
      `maxFiles ${maxFiles} must throw E_TYPE`
    );
  }
});

test('[S6] the cap does not alter the summary of an estate inside the cap', async () => {
  const dir = makeEstate(3);
  try {
    const capped = await auditEstate({ paths: [dir], deadline: '2026-11-14', maxFiles: 10 });
    const uncapped = await auditEstate({ paths: [dir], deadline: '2026-11-14' });
    assert.deepEqual(capped.summary, uncapped.summary, 'the cap is a resource limit only');
  } finally {
    removeEstate(dir);
  }
});

test('[S6] CLI exits 2 and prints /exceeds --max-files/ when the walk exceeds --max-files (E19)', () => {
  const dir = makeEstate(6);
  try {
    const out = spawnSync(CLI, ['scan', dir, '--deadline', '2026-11-14', '--max-files', '5'], {
      encoding: 'utf8',
      stdio: 'pipe',
    });
    assert.equal(out.status, 2, `expected exit 2, got ${out.status} (stdout: ${out.stdout})`);
    assert.match(String(out.stderr) + String(out.stdout), /exceeds --max-files/);
  } finally {
    removeEstate(dir);
  }
});

test('[S6] CLI exits 0 when the estate is exactly at --max-files', () => {
  const dir = makeEstate(6);
  try {
    const out = spawnSync(CLI, ['scan', dir, '--deadline', '2026-11-14', '--max-files', '6'], {
      encoding: 'utf8',
      stdio: 'pipe',
    });
    assert.equal(out.status, 0, `expected exit 0, got ${out.status} (stderr: ${out.stderr})`);
  } finally {
    removeEstate(dir);
  }
});
