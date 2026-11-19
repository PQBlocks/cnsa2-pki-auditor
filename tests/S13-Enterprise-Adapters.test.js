'use strict';

// Slice S13 ([P] Enterprise Adapters — SARIF/CBOM) — RED tests first.
// Contract (spec §5 S13): src/adapters/ exposes sarifAdapter and cbomAdapter
// behind a common contract {name: string, emit(report: AuditReport): string};
// the CLI --format sarif|cbom routes through them; package.json exposes the
// ./adapters subpath; outputs validate against the tests/schemas/ files
// vendored in S9.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { auditEstate } = require('../src/audit-estate.js');
const { buildReport } = require('../src/reporting.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');
const SCHEMAS = path.join(LANE, 'tests', 'schemas');
const SARIF_SCHEMA = JSON.parse(fs.readFileSync(path.join(SCHEMAS, 'sarif-2.1.0.json'), 'utf8'));
const BOM_XSD = path.join(SCHEMAS, 'bom-1.6.xsd');
const CATALOG = path.join(SCHEMAS, 'catalog.xml');
const BIN = path.join(LANE, 'bin', 'cnsa2-pki-audit');

function goldenResult() {
  return auditEstate({ paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-14' });
}

function validateSarif(text) {
  const Ajv = require('ajv-draft-04');
  const ajv = new Ajv({ allErrors: true, validateFormats: false });
  const validate = ajv.compile(SARIF_SCHEMA);
  const doc = JSON.parse(text);
  const ok = validate(doc);
  assert.ok(ok, `SARIF fails vendored schema: ${JSON.stringify(validate.errors)}`);
  return doc;
}

function validateCbom(text) {
  // os.tmpdir() honours TMPDIR, which points at a per-run directory that may
  // not have been materialised yet; make it before writing the scratch file.
  const base = os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  const tmp = path.join(base, `cnsa2-s13-${process.pid}-${Date.now()}.cbom`);
  fs.writeFileSync(tmp, text);
  try {
    execFileSync('xmllint', ['--noout', '--schema', BOM_XSD, tmp], {
      env: { ...process.env, XML_CATALOG_FILES: CATALOG },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

test('[S13] each adapter satisfies the {name, emit} contract', () => {
  const { sarifAdapter, cbomAdapter } = require('../src/adapters/index.js');
  assert.equal(sarifAdapter.name, 'sarif');
  assert.equal(cbomAdapter.name, 'cbom');
  for (const adapter of [sarifAdapter, cbomAdapter]) {
    assert.equal(typeof adapter.emit, 'function');
    assert.equal(typeof adapter.name, 'string');
  }
});

test('[S13] getAdapter resolves names case-insensitively and rejects unknown formats with E_TYPE', () => {
  const { adapters, getAdapter, sarifAdapter, cbomAdapter } = require('../src/adapters/index.js');
  assert.deepEqual(adapters().map((a) => a.name), ['sarif', 'cbom'], 'registry order is stable');
  assert.equal(adapters().length, 2);
  assert.equal(getAdapter('SARIF'), sarifAdapter);
  assert.equal(getAdapter('cbom'), cbomAdapter);
  assert.throws(
    () => getAdapter('pdf'),
    (err) => err.code === 'E_TYPE' && /sarif/.test(err.message) && /cbom/.test(err.message)
  );
  assert.throws(() => getAdapter(42), (err) => err.code === 'E_TYPE' && /string/.test(err.message));
});

test('[S13] sarifAdapter.emit output validates against the vendored SARIF 2.1.0 schema', async () => {
  const { sarifAdapter } = require('../src/adapters/index.js');
  const result = await goldenResult();
  const doc = validateSarif(sarifAdapter.emit(result));
  assert.equal(doc.runs.length, 1);
  assert.equal(doc.runs[0].results.length, result.verdicts.length);
  for (const r of doc.runs[0].results) {
    assert.equal(r.properties['vuln-status'], 'none');
  }
});

test('[S13] cbomAdapter.emit output validates with xmllint against the vendored CycloneDX 1.6 XSD', async () => {
  const { cbomAdapter } = require('../src/adapters/index.js');
  const result = await goldenResult();
  const xml = cbomAdapter.emit(result);
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  validateCbom(xml);
  assert.match(xml, /<property name="vuln-status">none<\/property>/);
});

test('[S13] adapters are deterministic and accept a pure AuditReport (summary + findings)', async () => {
  const { sarifAdapter, cbomAdapter } = require('../src/adapters/index.js');
  const result = await goldenResult();
  const report = buildReport(result.summary, result.findings);
  assert.equal(typeof report.verdicts, 'undefined');
  assert.equal(sarifAdapter.emit(result), sarifAdapter.emit(result));
  assert.equal(cbomAdapter.emit(result), cbomAdapter.emit(result));
  // A pure AuditReport is structurally valid; with no verdicts both documents
  // are still schema-valid and carry zero per-certificate entries.
  const sarif = validateSarif(sarifAdapter.emit(report));
  assert.equal(sarif.runs[0].results.length, 0);
  validateCbom(cbomAdapter.emit(report));
});

test('[S13] adapters reject a non-report input with E_TYPE', () => {
  const { sarifAdapter, cbomAdapter } = require('../src/adapters/index.js');
  for (const adapter of [sarifAdapter, cbomAdapter]) {
    for (const bad of [null, 42, [], 'report']) {
      assert.throws(() => adapter.emit(bad), (err) => err.code === 'E_TYPE', `${adapter.name} must reject ${String(bad)}`);
    }
    assert.throws(() => adapter.emit({ findings: [] }), (err) => err.code === 'E_TYPE' && /summary/.test(err.message));
  }
});

test('[S13] CLI --format sarif routes through the adapter and emits schema-valid SARIF', async () => {
  const result = await goldenResult();
  const out = execFileSync('node', [
    BIN, 'scan', CORPUS, '--deadline', '2026-11-14', '--scan-date', '2026-11-14', '--format', 'sarif',
  ], { encoding: 'utf8' });
  const doc = validateSarif(out);
  assert.equal(doc.runs[0].results.length, result.verdicts.length);
});

test('[S13] CLI --format cbom routes through the adapter and emits schema-valid CBOM', async () => {
  const out = execFileSync('node', [
    BIN, 'scan', CORPUS, '--deadline', '2026-11-14', '--scan-date', '2026-11-14', '--format', 'cbom',
  ], { encoding: 'utf8' });
  assert.match(out, /<bom xmlns="http:\/\/cyclonedx\.org\/schema\/bom\/1\.6"/);
  validateCbom(out);
});

test('[S13] CLI rejects an unsupported format with exit 2 naming the supported formats', () => {
  assert.throws(
    () => execFileSync('node', [
      BIN, 'scan', CORPUS, '--deadline', '2026-11-14', '--format', 'pdf',
    ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }),
    (err) => err.status === 2 && /sarif/.test(String(err.stderr)) && /cbom/.test(String(err.stderr))
  );
});

test('[S13] package.json exposes the ./adapters subpath', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(LANE, 'package.json'), 'utf8'));
  assert.equal(typeof pkg.exports, 'object');
  assert.equal(pkg.exports['./adapters'], './src/adapters/index.js');
  assert.equal(pkg.exports['.'], './lib/index.js');
});
