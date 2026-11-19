'use strict';

// Official ACVP vectors over the ML-DSA-87 ML-DSA-sigVer-FIPS204 corpus
// (vendored byte-identical under tests/official-vectors/ — see PROVENANCE.md).
//
// This lane's product does NOT implement cryptographic primitives; it delegates
// signature verification to node:crypto (OpenSSL 3.6.5), which src/verify.js
// exercises. This test measures exactly that delegated engine against the
// published ACVP corpus — denominator preserved, discrepancies itemized (R17).
// No ACVP conformance is claimed or implied (spec §4).
//
// Coverage accounting (180 cases total in the set; 60 ML-DSA-87):
//   tgId 5  external pure, context   15 cases — 12 match, 3 mismatch (node has no context param)
//   tgId 6  external preHash SHA3-512 15 cases — unexpressible via node:crypto
//   tgId 11 internal, mu             15 cases — unexpressible without implementing FIPS 204 μ (forbidden here)
//   tgId 12 internal pure            15 cases — 12 match, 3 mismatch (node rejects expected-valid vectors)
// Expressed: 30/60; match 24; mismatch 6 (tcId 63, 67, 70, 168, 178, 180);
// unexpressible 30. A tcId that flips from mismatch to match means the engine
// changed: update the documented delta with the new measurement.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// Product import (R15): the vectors exercise the same engine the product ships.
const { verifyCertificate } = require('../src/index.js');

const VECTORS = path.join(__dirname, 'official-vectors');
const prompt = JSON.parse(fs.readFileSync(path.join(VECTORS, 'prompt.json'), 'utf8'));
const expected = JSON.parse(fs.readFileSync(path.join(VECTORS, 'expectedResults.json'), 'utf8'));

const MLDSA87_OID = Buffer.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]);

function spkiDer(rawKey) {
  const oid = Buffer.concat([Buffer.from([0x06, 0x09]), MLDSA87_OID]);
  const algSeq = Buffer.concat([Buffer.from([0x30, oid.length]), oid]);
  const bitStrBody = Buffer.concat([Buffer.from([0x00]), rawKey]);
  const bitStr = Buffer.concat([
    Buffer.from([0x03, 0x82, (bitStrBody.length >> 8) & 0xff, bitStrBody.length & 0xff]),
    bitStrBody,
  ]);
  const seqBody = Buffer.concat([algSeq, bitStr]);
  return Buffer.concat([
    Buffer.from([0x30, 0x82, (seqBody.length >> 8) & 0xff, seqBody.length & 0xff]),
    seqBody,
  ]);
}

const expectedByKey = new Map();
let mldsa87Cases = 0;
for (const g of expected.testGroups) {
  if (prompt.testGroups.find((x) => x.tgId === g.tgId)?.parameterSet !== 'ML-DSA-87') continue;
  for (const t of g.tests) {
    expectedByKey.set(`${g.tgId}:${t.tcId}`, t.testPassed);
    mldsa87Cases += 1;
  }
}

test('[official-vectors] ACVP ML-DSA-sigVer-FIPS204 carries exactly the 60 ML-DSA-87 cases and the product surface is wired', () => {
  assert.equal(mldsa87Cases, 60, 'denominator of ML-DSA-87 cases must be preserved');
  assert.equal(typeof verifyCertificate, 'function');
});

test('[official-vectors] node:crypto vs ACVP expectedResults over expressible ML-DSA-87 cases', () => {
  let match = 0;
  let mismatch = 0;
  let unexpressible = 0;
  const mismatchTcIds = [];
  for (const g of prompt.testGroups) {
    if (g.parameterSet !== 'ML-DSA-87') continue;
    for (const t of g.tests) {
      const want = expectedByKey.get(`${g.tgId}:${t.tcId}`);
      assert.notEqual(want, undefined, `missing expectedResults entry for tgId ${g.tgId} tcId ${t.tcId}`);
      if (t.hashAlg || t.mu) {
        unexpressible += 1;
        continue;
      }
      const key = crypto.createPublicKey({
        key: spkiDer(Buffer.from(t.pk, 'hex')),
        format: 'der',
        type: 'spki',
      });
      const got = crypto.verify(null, Buffer.from(t.message, 'hex'), key, Buffer.from(t.signature, 'hex'));
      if (got === want) match += 1;
      else { mismatch += 1; mismatchTcIds.push(t.tcId); }
    }
  }

  // Partition invariant: every case is accounted for exactly once (R17).
  assert.equal(match + mismatch + unexpressible, 60);
  assert.equal(unexpressible, 30, 'tgIds 6 (preHash SHA3-512) and 11 (internal mu) are not expressible via node:crypto');
  // The documented six-case engine/ACVP delta (see PROVENANCE.md).
  assert.deepEqual(mismatchTcIds.sort((a, b) => a - b), [63, 67, 70, 168, 178, 180]);
  assert.equal(match, 24);
});
