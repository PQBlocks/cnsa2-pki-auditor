'use strict';

// G3 budget-feasibility smoke for the VALUE-CASE.md §4 kill metric.
//
// The kill metric (VALUE-CASE.md §4, verbatim thresholds):
//   on a 200-certificate corpus (40 RSA-2048, 40 ECDSA-P256, 40 ML-DSA-65,
//   40 ML-DSA-87, 20 hybrid/composite, 20 expired or cross-signed chains),
//   the auditor must (a) misclassify <= 2% of certificates,
//   (b) emit <= 1% false non-compliance, and (c) finish the estate
//   (chain building + CBOM + SARIF) in under 60 seconds single-threaded.
//
// What this test proves at IMPLEMENT time: the per-certificate budget implied
// by kill clause (c) is 60000 ms / 200 certificates = 300 ms per cert, and the
// current audit path runs the golden corpus at a tiny fraction of that. It
// exists so a gross budget regression is caught at G3, not at BENCH (G4).
// What it does NOT prove: the parameter-level classification accuracy of
// clauses (a) and (b) on the full 200-cert corpus — that needs the corpus
// itself (slice S10 / BENCH stage) and is not claimed here.
//
// ASSERTS against the kill budget: wall-clock budget < 300 ms per certificate
// with a 10x safety margin (< 30 ms per cert observed would be typical; the
// hard assert is per-cert <= 300 ms, the kill clause (c) budget).

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { auditEstate } = require('../src/audit-estate.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');
const KILL_BUDGET_MS_PER_CERT = 300; // 60 000 ms kill budget / 200 certs (VALUE-CASE §4)
const KILL_BUDGET_TOTAL_MS = 60_000;

test('[kill-budget] golden corpus audit honors the per-certificate kill budget (§4 clause c)', async () => {
  const started = process.hrtime.bigint();
  const result = await auditEstate({
    paths: [CORPUS],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
  });
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;

  assert.equal(result.summary.total, 1, 'sanity: the corpus is one certificate');
  const perCertMs = elapsedMs / result.summary.total;
  assert.ok(
    perCertMs <= KILL_BUDGET_MS_PER_CERT,
    `audit took ${perCertMs.toFixed(3)} ms per certificate; kill clause (c) budget is ${KILL_BUDGET_MS_PER_CERT} ms`
  );
  assert.ok(
    elapsedMs <= KILL_BUDGET_TOTAL_MS,
    `audit took ${elapsedMs.toFixed(1)} ms; kill clause (c) budget is ${KILL_BUDGET_TOTAL_MS} ms even for a 1-cert stand-in`
  );
});
