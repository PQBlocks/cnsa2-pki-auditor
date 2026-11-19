'use strict';

// S13 — Enterprise adapters (spec §5 S13).
//
// One contract for every machine-readable evidence format this product emits:
//
//   { name: string, emit(report: AuditReport): string }
//
// The adapters are thin, pure views over the S9 generators in src/reporting.js
// (SARIF 2.1 and CycloneDX 1.6 CBOM). They do not re-implement either format;
// they add the stable adapter interface the CLI (`--format sarif|cbom`) and
// downstream integrations (subpath `./adapters`) program against, plus the
// input validation that keeps a non-report from reaching the generators.

const { generateSARIF, generateCBOM } = require('../reporting.js');

function adapterError(message) {
  const err = new Error(message);
  err.code = 'E_TYPE';
  return err;
}

// A valid adapter input is any object carrying a `summary` object: the
// AuditReport type (summary + findings) and the wider AuditEstateResult
// (which is a structural subtype, spec §1) both satisfy this.
function requireReport(report, adapterName) {
  if (report === null || typeof report !== 'object' || Array.isArray(report)) {
    throw adapterError(`${adapterName}.emit expects an audit report object`);
  }
  if (report.summary === null || typeof report.summary !== 'object' || Array.isArray(report.summary)) {
    throw adapterError(`${adapterName}.emit expects report.summary to be an object`);
  }
  return report;
}

const sarifAdapter = Object.freeze({
  name: 'sarif',
  emit(report) {
    return generateSARIF(requireReport(report, 'sarifAdapter'));
  },
});

const cbomAdapter = Object.freeze({
  name: 'cbom',
  emit(report) {
    return generateCBOM(requireReport(report, 'cbomAdapter'));
  },
});

// Deterministic ordering: the registry is the single source of truth for
// "which formats exist" and for the usage/error message.
const ADAPTERS = Object.freeze([sarifAdapter, cbomAdapter]);

function adapters() {
  return ADAPTERS.slice();
}

function getAdapter(name) {
  if (typeof name !== 'string') {
    throw adapterError('adapter name must be a string');
  }
  const wanted = name.toLowerCase();
  const found = ADAPTERS.find((a) => a.name === wanted);
  if (!found) {
    throw adapterError(`unknown adapter: ${name} (supported: ${ADAPTERS.map((a) => a.name).join(', ')})`);
  }
  return found;
}

module.exports = { sarifAdapter, cbomAdapter, adapters, getAdapter };
