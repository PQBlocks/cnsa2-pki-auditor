'use strict';

// S9 — [S5] SARIF + CBOM emission (spec §4/§6; S9 slice row; E11)
//
// Contract under test:
//   - generateSARIF(report) -> SARIF-2.1.0 string; validates against the
//     vendored OASIS JSON Schema (tests/schemas/sarif-2.1.0.json);
//     run.status = 'complete'; every inspected certificate carries
//     vuln-status = none;
//   - generateCBOM(report) -> CycloneDX 1.6 CBOM XML string; validates with
//     `xmllint --schema` against the vendored tests/schemas/bom-1.6.xsd;
//     every inspected certificate component carries vuln-status = none;
//   - PKCS#12 passwords never appear in either output (E11);
//   - both generators are deterministic: same report -> same bytes;
//   - garbage input (non-object) raises E_TYPE;
//   - the committed release/2026-11-15 artifacts match a fresh regeneration.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { auditEstate } = require('../src/audit-estate.js');
const { generateSARIF, generateCBOM } = require('../src/reporting.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');
const SCHEMAS = path.join(LANE, 'tests', 'schemas');
const SARIF_SCHEMA = JSON.parse(fs.readFileSync(path.join(SCHEMAS, 'sarif-2.1.0.json'), 'utf8'));
const CATALOG = path.join(SCHEMAS, 'catalog.xml');
const BOM_XSD = path.join(SCHEMAS, 'bom-1.6.xsd');

function goldenResult() {
  return auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-14' });
}

test('[S9] SARIF output validates against the vendored OASIS SARIF 2.1.0 schema', async () => {
  const report = await goldenResult();
  const sarif = JSON.parse(generateSARIF(report));
  const Ajv = require('ajv-draft-04');
  const ajv = new Ajv({ allErrors: true, validateFormats: false });
  const validate = ajv.compile(SARIF_SCHEMA);
  const ok = validate(sarif);
  assert.ok(ok, `SARIF fails vendored schema: ${JSON.stringify(validate.errors)}`);
});

test('[S9] SARIF run is complete, names the tool, and marks every cert vuln-status=none', async () => {
  const report = await goldenResult();
  const sarif = JSON.parse(generateSARIF(report));

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'cnsa2-pki-audit');
  assert.equal(run.properties.status, 'complete');
  assert.equal(run.invocations[0].executionSuccessful, true);
  assert.equal(run.results.length, report.verdicts.length);
  for (const result of run.results) {
    assert.equal(result.properties['vuln-status'], 'none');
  }
});

test('[S9] CBOM validates with xmllint against the vendored CycloneDX 1.6 XSD', async () => {
  const report = await goldenResult();
  const cbom = generateCBOM(report);
  const tmp = path.join(os.tmpdir(), `cnsa2-s9-${process.pid}-${Date.now()}.cbom`);
  fs.writeFileSync(tmp, cbom);
  try {
    execFileSync(
      'xmllint',
      ['--noout', '--schema', BOM_XSD, tmp],
      { env: { ...process.env, XML_CATALOG_FILES: CATALOG }, stdio: ['ignore', 'pipe', 'pipe'] }
    );
  } finally {
    fs.rmSync(tmp, { force: true });
  }
});

test('[S9] CBOM is a CycloneDX 1.6 bom, one cryptographic-asset per inspected cert, all vuln-status=none', async () => {
  const report = await goldenResult();
  const cbom = generateCBOM(report);

  assert.match(cbom, /<bom xmlns="http:\/\/cyclonedx\.org\/schema\/bom\/1\.6"/);
  const components = cbom.match(/<component type="cryptographic-asset"/g) || [];
  assert.equal(components.length, report.verdicts.length);
  const vuln = cbom.match(/<property name="vuln-status">none<\/property>/g) || [];
  assert.equal(vuln.length, report.verdicts.length, 'every inspected certificate carries vuln-status=none');
});

test('[S9] both generators are deterministic for the same report', async () => {
  const report = await goldenResult();
  assert.equal(generateSARIF(report), generateSARIF(report));
  assert.equal(generateCBOM(report), generateCBOM(report));
});

test('[S9] generators reject non-object input with E_TYPE', async () => {
  for (const bad of [null, 'report', 42, [1]]) {
    assert.throws(() => generateSARIF(bad), (err) => err && err.code === 'E_TYPE');
    assert.throws(() => generateCBOM(bad), (err) => err && err.code === 'E_TYPE');
  }
});

test('[S9] E11: a PKCS#12 password never appears in SARIF or CBOM output', async () => {
  const marker = 's3cr3t-pkcs12-marker-do-not-leak';
  const report = await auditEstate({
    paths: [CORPUS],
    deadline: '2026-11-14',
    scanDate: '2026-11-14',
    pkcs12Password: marker,
  });
  assert.ok(!generateSARIF(report).includes(marker) && !/pkcs12Password/i.test(generateSARIF(report)));
  assert.ok(!generateCBOM(report).includes(marker) && !/pkcs12Password/i.test(generateCBOM(report)));
});

test('[S9] an empty report still yields schema-valid SARIF and a schema-valid empty CBOM', async () => {
  const report = await auditEstate({ paths: [], deadline: '2026-11-14', scanDate: '2026-11-14' });
  const sarif = JSON.parse(generateSARIF(report));
  assert.equal(sarif.runs[0].results.length, 0);
  const Ajv = require('ajv-draft-04');
  const ajv = new Ajv({ allErrors: true, validateFormats: false });
  assert.ok(ajv.compile(SARIF_SCHEMA)(sarif), 'empty SARIF must still validate');

  const tmp = path.join(os.tmpdir(), `cnsa2-s9-empty-${process.pid}-${Date.now()}.cbom`);
  fs.writeFileSync(tmp, generateCBOM(report));
  try {
    execFileSync(
      'xmllint',
      ['--noout', '--schema', BOM_XSD, tmp],
      { env: { ...process.env, XML_CATALOG_FILES: CATALOG }, stdio: ['ignore', 'pipe', 'pipe'] }
    );
  } finally {
    fs.rmSync(tmp, { force: true });
  }
});

test('[S9] committed release artifacts match a fresh regeneration from the golden corpus', async () => {
  const report = await goldenResult();
  const sarifPath = path.join(LANE, 'release', '2026-11-15.sarif');
  const cbomPath = path.join(LANE, 'release', '2026-11-15.cbom');
  if (fs.existsSync(sarifPath)) {
    assert.equal(fs.readFileSync(sarifPath, 'utf8'), generateSARIF(report), 'release/2026-11-15.sarif is stale');
  }
  if (fs.existsSync(cbomPath)) {
    assert.equal(fs.readFileSync(cbomPath, 'utf8'), generateCBOM(report), 'release/2026-11-15.cbom is stale');
  }
});
