'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const registryPath = path.resolve(__dirname, '..', 'src', 'registry.json');
const registry = JSON.parse(fs.readFileSync(registryPath, 'utf8'));

const fipsSigAlgRange = [17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

test('S5: Profile Registry loads without error', async (t) => {
  t.assert.ok(registry, 'registry should load');
  t.assert.ok(registry.ml_dsa_oids, 'ml_dsa_oids should exist');
  t.assert.ok(registry.ml_kem_oids, 'ml_kem_oids should exist');
  t.assert.ok(registry.slh_dsa_oids, 'slh_dsa_oids should exist');
  t.assert.ok(registry.classical_oids, 'classical_oids should exist');
});

test('S5: Registry has 5 new sigAlg entries with digest-strength', async (t) => {
  const newSigAlgs = ['sigAlg 32', 'sigAlg 33', 'sigAlg 34', 'sigAlg 35', 'sigAlg 36'];
  for (const arc of newSigAlgs) {
    const found = Object.values(registry.slh_dsa_oids).some(
      entry => entry.arc === arc || entry.arc === arc.replace('sigAlg', 'sigAlgs')
    );
    t.assert.ok(found, `registry should contain ${arc}`);
  }
});

test('S5: Each sigAlg entry has digestStrength', async (t) => {
  const newArcs = ['sigAlgs 32', 'sigAlgs 33', 'sigAlgs 34', 'sigAlgs 35', 'sigAlgs 36'];
  for (const arc of newArcs) {
    const entry = Object.values(registry.slh_dsa_oids).find(e => e.arc === arc);
    t.assert.ok(entry && typeof entry.digestStrength === 'number',
      `entry with arc ${arc} should have a numeric digestStrength`);
  }
});

test('S5: All existing sigAlgs 17-31 are present and valid', async (t) => {
  // RegistryJSON has separate maps; ml_dsa_oids has 17-19, slh_dsa_oids has 20-31+ per spec/spec.md §1.2 line 45
  const allArcs = [
    ...Object.values(registry.ml_dsa_oids).map(e => e.arc),
    ...Object.values(registry.slh_dsa_oids).map(e => e.arc)
  ];
  for (let i = 17; i <= 31; i++) {
    const found = allArcs.some(a => a.includes(String(i)));
    t.assert.ok(found, `sigAlg ${i} should be present in registry`);
  }
});

test('S5: digests trength values are valid positive integers', async (t) => {
  const newArcs = ['sigAlgs 32', 'sigAlgs 33', 'sigAlgs 34', 'sigAlgs 35', 'sigAlgs 36'];
  for (const arc of newArcs) {
    const entry = Object.values(registry.slh_dsa_oids).find(e => e.arc === arc);
    t.assert.ok(entry && Number.isInteger(entry.digestStrength) && entry.digestStrength > 0,
      `entry with arc ${arc} should have a positive integer digestStrength`);
  }
});