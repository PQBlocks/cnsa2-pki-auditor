'use strict';

// Public surface — exactly the nine named functions of the spec §1 Public API.
// Do not add exports here (S12 verifies the shipped surface is exactly this).

const { auditEstate, loadRegistry } = require('./audit-estate.js');
const { auditStream } = require('./streaming.js');
const { parsePEM, parseDER } = require('./serialization.js');
const { generateSARIF, generateCBOM, buildReport } = require('./reporting.js');
const { verifyCertificate } = require('./verify.js');

module.exports = {
  auditEstate,
  auditStream,
  verifyCertificate,
  loadRegistry,
  buildReport,
  generateSARIF,
  generateCBOM,
  parsePEM,
  parseDER,
};
