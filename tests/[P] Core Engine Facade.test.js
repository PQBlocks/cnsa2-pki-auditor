'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function mulberry32(seed) {
  let t = seed >>> 0;
  return function () {
    t += 0x6D2B79F5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}
function randInt(rng, min, max) {
  return Math.floor(rng() * (max - min + 1)) + min;
}

const { auditEstate } = require('../src/audit-estate.js');

test('[S1] empty paths - randomized variations (seeded)', async (t) => {
  const rng = mulberry32(0xC0FFEE01);
  for (let i = 0; i < 3; i++) {
    const seed = randInt(rng, 1, 1e9);
    await t.test(`iteration ${i} seed=${seed}`, async () => {
      const deadline = new Date(Date.UTC(2026, 10, 14));
      const result = await auditEstate({ paths: [], deadline });
      assert.ok(result && typeof result === 'object', 'result should be an object');
      assert.ok(result.summary && typeof result.summary === 'object', 'summary should exist');
      assert.equal(result.summary.total, 0, 'empty paths => total 0');
      assert.equal(result.summary.conformant, 0, 'empty paths => conformant 0');
      assert.ok(Array.isArray(result.findings), 'findings should be an array');
      assert.ok(Array.isArray(result.verdicts), 'verdicts should be an array');
      assert.equal(result.findings.length, 0);
      assert.equal(result.verdicts.length, 0);
      assert.equal(typeof result.scanDate, 'string', 'scanDate should be echoed as string');
    });
  }
});

test('[S1] oversized PEM throws E_SIZE (E3) - randomized variations (seeded)', async (t) => {
  const rng = mulberry32(0xBADF00D2);
  for (let i = 0; i < 3; i++) {
    const seed = randInt(rng, 1, 1e9);
    await t.test(`iteration ${i} seed=${seed}`, async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cnsa2-s1-e3-'));
      try {
        const maxFileBytes = 64;
        const oversized = '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(maxFileBytes + randInt(rng, 10, 200)) + '\n-----END CERTIFICATE-----\n';
        const filePath = path.join(tmpDir, `oversized-${seed}.pem`);
        fs.writeFileSync(filePath, oversized, 'utf8');
        let err;
        try {
          await auditEstate({ paths: [filePath], deadline: '2026-11-14', maxFileBytes });
        } catch (e) {
          err = e;
        }
        assert.ok(err, 'expected auditEstate to throw for oversized PEM (E3)');
        assert.equal(err.code, 'E_SIZE', 'error.code must be E_SIZE');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  }
});

test('[S1] type-confused profile throws E_TYPE (E4) - randomized variations (seeded)', async (t) => {
  const rng = mulberry32(0xFEEDFACE);
  const badProfiles = [123, 0, -1, 42.5, NaN, Infinity, 7];
  for (let i = 0; i < 3; i++) {
    const seed = randInt(rng, 1, 1e9);
    await t.test(`iteration ${i} seed=${seed}`, async () => {
      const bad = badProfiles[randInt(rng, 0, badProfiles.length - 1)];
      let err;
      try {
        await auditEstate({ deadline: '2026-11-14', paths: [], profile: bad });
      } catch (e) {
        err = e;
      }
      assert.ok(err, 'expected auditEstate to throw for type-confused profile (E4)');
      assert.equal(err.code, 'E_TYPE', 'error.code must be E_TYPE');
    });
  }
});
