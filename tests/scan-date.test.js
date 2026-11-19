'use strict';

// S7 — [S3] scanDate injectable clock (spec §1.1, §1.6, §2; §3 R1; S7 slice row)
//
// Contract under test:
//   - scanDate is the verdict as-of clock: when supplied it replaces the wall
//     clock for every verdict, finding and timestamp (§1.6);
//   - it is ISO 'YYYY-MM-DD' and must name a real calendar day;
//   - auditEstate({deadline, scanDate}) yields identical CertificateVerdict.status
//     values regardless of the system clock (S7 slice row, golden test);
//   - two runs at different real times with the same scanDate produce identical
//     statuses (S7 slice row);
//   - with scanDate omitted, the as-of day defaults to the wall clock truncated
//     to the UTC day, and AuditEstateResult.scanDate echoes the effective value
//     (§2, §1.6);
//   - scanDate never rescues an expired certificate and never masks one
//     (§1.1: notAfter <= scanDate -> disallowed, reason 'expired').

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { auditEstate } = require('../src/audit-estate.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');

// Run `fn` with Date pinned to `iso` (UTC), restoring the real Date afterwards.
// The estate walk and X509Certificate validity parsing do not depend on the
// global Date, so pinning it here proves the verdicts do not either.
async function withFakeNow(iso, fn) {
  const RealDate = global.Date;
  const fixed = new RealDate(iso).getTime();
  assert.ok(Number.isFinite(fixed), `test bug: unparsable fake instant ${iso}`);
  class FakeDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) return new RealDate(fixed);
      return new RealDate(...args);
    }
    static now() { return fixed; }
  }
  global.Date = FakeDate;
  try {
    return await fn();
  } finally {
    global.Date = RealDate;
  }
}

test('[S7] golden: statuses under scanDate 2026-11-13 do not depend on the system clock', async () => {
  const baseline = await auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' });
  const epoch1999 = await withFakeNow('1999-01-01T00:00:00.000Z', () =>
    auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' }));
  const epoch2099 = await withFakeNow('2099-12-31T23:59:59.000Z', () =>
    auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' }));

  assert.deepEqual(
    epoch1999.verdicts.map((v) => v.status),
    baseline.verdicts.map((v) => v.status),
    'statuses are identical when the wall clock is pinned to 1999'
  );
  assert.deepEqual(
    epoch2099.verdicts.map((v) => v.status),
    baseline.verdicts.map((v) => v.status),
    'statuses are identical when the wall clock is pinned to 2099'
  );
  assert.deepEqual(epoch1999.summary, baseline.summary);
  assert.deepEqual(epoch2099.summary, baseline.summary);
});

test('[S7] two runs at different real times with the same scanDate produce identical statuses', async () => {
  const runA = await auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' });
  const runB = await auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' });
  assert.deepEqual(runB.verdicts.map((v) => v.status), runA.verdicts.map((v) => v.status));
  assert.deepEqual(runB.verdicts, runA.verdicts, 'full verdicts (incl. evidence) are reproducible');
  assert.deepEqual(runB.summary, runA.summary);
});

test('[S7] the supplied scanDate is echoed everywhere (result, verdicts)', async () => {
  const result = await auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-13' });
  assert.equal(result.scanDate, '2026-11-13', 'AuditEstateResult.scanDate echoes the effective day');
  assert.ok(result.verdicts.length > 0, 'the corpus yields at least one verdict');
  for (const v of result.verdicts) {
    assert.equal(v.timestamp, '2026-11-13', 'every verdict timestamp is the pinned as-of day');
  }
});

test('[S7] the injected clock flips an expiry verdict at the notAfter boundary (§1.1)', async () => {
  // valid-corpus.pem: Not After Nov 13 16:53:35 2027 GMT -> the as-of day
  // '2027-11-13' lands on the expiry date (notAfter <= scanDate) while
  // '2027-11-12' is the last day that is in date.
  const onBoundary = await auditEstate({ paths: [CORPUS], deadline: '2027-12-31', scanDate: '2027-11-13' });
  const dayBefore = await auditEstate({ paths: [CORPUS], deadline: '2027-12-31', scanDate: '2027-11-12' });

  assert.equal(onBoundary.verdicts[0].status, 'disallowed');
  assert.equal(onBoundary.verdicts[0].reason, 'expired');
  assert.equal(dayBefore.verdicts[0].status, 'conformant');
  assert.equal(dayBefore.verdicts[0].reason, 'meets-floor');
});

test('[S7] omitted scanDate defaults to the wall clock truncated to the UTC day (§2)', async () => {
  const before = new Date().toISOString().slice(0, 10);
  const result = await auditEstate({ paths: [CORPUS], deadline: '2026-11-14' });
  const after = new Date().toISOString().slice(0, 10);

  assert.ok(
    result.scanDate === before || result.scanDate === after,
    `default scanDate ${result.scanDate} is the UTC day of the run (before=${before}, after=${after})`
  );
  assert.match(result.scanDate, /^\d{4}-\d{2}-\d{2}$/);
  for (const v of result.verdicts) {
    assert.equal(v.timestamp, result.scanDate, 'verdict timestamps use the defaulted as-of day');
  }
});

test('[S7] default scanDate under a fake 2099 clock is truncated to the fake UTC day (§2)', async () => {
  const result = await withFakeNow('2099-12-31T10:00:00.000Z', () =>
    auditEstate({ paths: [CORPUS], deadline: '2100-01-01' }));
  assert.equal(result.scanDate, '2099-12-31');
  assert.equal(result.verdicts[0].timestamp, '2099-12-31');
});

test('[S7] malformed scanDate strings are rejected with E_TYPE', async () => {
  const bad = ['not-a-date', '2026/11/13', '2026-11-3', '20261113', '', ' 2026-11-13', '2026-11-13T00:00:00Z'];
  for (const scanDate of bad) {
    await assert.rejects(
      () => auditEstate({ paths: [], deadline: '2026-11-14', scanDate }),
      (err) => err && err.code === 'E_TYPE',
      `scanDate ${JSON.stringify(scanDate)} must throw E_TYPE`
    );
  }
});

test('[S7] scanDate naming no real calendar day is rejected with E_TYPE', async () => {
  const bad = ['2026-13-01', '2026-00-10', '2026-02-30', '2025-02-29', '2026-04-31', '2026-12-32', '2026-01-00'];
  for (const scanDate of bad) {
    await assert.rejects(
      () => auditEstate({ paths: [], deadline: '2026-11-14', scanDate }),
      (err) => err && err.code === 'E_TYPE',
      `scanDate ${scanDate} must throw E_TYPE`
    );
  }
});

test('[S7] valid leap day 2028-02-29 is accepted as a scanDate', async () => {
  const result = await auditEstate({ paths: [], deadline: '2026-11-14', scanDate: '2028-02-29' });
  assert.equal(result.scanDate, '2028-02-29');
});

test('[S7] a non-string scanDate is rejected with E_TYPE', async () => {
  for (const scanDate of [20261113, null, {}, [], true]) {
    await assert.rejects(
      () => auditEstate({ paths: [], deadline: '2026-11-14', scanDate }),
      (err) => err && err.code === 'E_TYPE',
      `scanDate ${JSON.stringify(scanDate)} must throw E_TYPE`
    );
  }
});

test('[S7] supplying scanDate never waives the required deadline (E22)', async () => {
  await assert.rejects(
    () => auditEstate({ paths: [], scanDate: '2026-11-13' }),
    (err) => err && err.code === 'E_TYPE'
  );
});

test('[S7] failOn cannot backdate a scanDate verdict (§1.4)', async () => {
  const a = await auditEstate({ paths: [CORPUS], deadline: '2027-12-31', scanDate: '2027-11-13', failOn: 'due' });
  const b = await auditEstate({ paths: [CORPUS], deadline: '2027-12-31', scanDate: '2027-11-13', failOn: 'unknown' });
  assert.deepEqual(a.summary, b.summary, 'failOn never alters counts for the same corpus and scanDate');
  assert.deepEqual(a.verdicts.map((v) => v.status), b.verdicts.map((v) => v.status));
});
