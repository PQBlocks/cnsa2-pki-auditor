'use strict';

/**
 * S17: [S2] CLI output formats
 * - Extend `bin/cnsa2-pki-audit` --format to json|sarif|cbom|text (default text)
 * - Golden-file tests: run CLI against brief/golden-vectors/valid-corpus.pem for
 *   each format and diff against tests/fixtures/expected-{json,sarif,cbom,txt}
 * - SARIF/CBOM goldens validated against tests/schemas/ files vendored in S9
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'cnsa2-pki-audit');
const CORPUS = path.join(ROOT, 'brief', 'golden-vectors', 'valid-corpus.pem');
const FIXTURES = path.join(ROOT, 'tests', 'fixtures');
const SCHEMAS = path.join(ROOT, 'tests', 'schemas');

const CLI_ARGS_BASE = [
  'scan',
  CORPUS,
  '--profile', 'cnsa2.0',
  '--deadline', '2026-11-14',
  '--scan-date', '2026-11-14',
];

function runCli(format) {
  return execFileSync(process.execPath, [BIN, ...CLI_ARGS_BASE, '--format', format], {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

test('[S17] --format text matches expected-txt.txt golden', () => {
  const actual = runCli('text');
  const expected = fs.readFileSync(path.join(FIXTURES, 'expected-txt.txt'), 'utf8');
  assert.equal(actual, expected);
});

test('[S17] --format json matches expected-json.json golden', () => {
  const actual = runCli('json');
  const expected = fs.readFileSync(path.join(FIXTURES, 'expected-json.json'), 'utf8');
  assert.equal(actual, expected);
  assert.deepEqual(JSON.parse(actual), JSON.parse(expected));
});

test('[S17] --format sarif matches expected-sarif.json golden and validates against vendored schema', async () => {
  const actual = runCli('sarif');
  const expected = fs.readFileSync(path.join(FIXTURES, 'expected-sarif.json'), 'utf8');
  assert.equal(actual, expected);

  const Ajv = require('ajv-draft-04');
  const sarifSchema = JSON.parse(fs.readFileSync(path.join(SCHEMAS, 'sarif-2.1.0.json'), 'utf8'));
  const ajv = new Ajv({ allErrors: true, validateFormats: false });
  const validate = ajv.compile(sarifSchema);
  const doc = JSON.parse(actual);
  const ok = validate(doc);
  assert.ok(ok, `SARIF schema validation failed: ${JSON.stringify(validate.errors)}`);
});

test('[S17] --format cbom matches expected-cbom.xml golden and validates against vendored XSD', () => {
  const actual = runCli('cbom');
  const expected = fs.readFileSync(path.join(FIXTURES, 'expected-cbom.xml'), 'utf8');
  assert.equal(actual, expected);

  const CATALOG = path.join(SCHEMAS, 'catalog.xml');
  const BOM_XSD = path.join(SCHEMAS, 'bom-1.6.xsd');
  const tmp = path.join(os.tmpdir(), `s17-cbom-${process.pid}-${Date.now()}.xml`);
  fs.writeFileSync(tmp, actual, 'utf8');
  try {
    execFileSync('xmllint', ['--noout', '--schema', BOM_XSD, tmp], {
      cwd: ROOT,
      env: { ...process.env, XML_CATALOG_FILES: CATALOG },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } finally {
    fs.rmSync(tmp, { force: true });
  }
});

test('[S17] default format is text and matches expected-txt.txt', () => {
  const actual = execFileSync(process.execPath, [BIN, ...CLI_ARGS_BASE], {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const expected = fs.readFileSync(path.join(FIXTURES, 'expected-txt.txt'), 'utf8');
  assert.equal(actual, expected);
});
