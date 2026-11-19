#!/usr/bin/env node
'use strict';

const path = require('node:path');
const fs = require('node:fs');

let auditor;
try {
  auditor = require('r1-cnsa2-pki-auditor-npm');
} catch (e1) {
  try {
    auditor = require('@pqblocks/cnsa2-pki-auditor');
  } catch (e2) {
    auditor = require('../lib/index.js');
  }
}
const { auditEstate } = auditor;

const MODULE_ROOT = path.resolve(__dirname, '..');
const CORPUS_CANDIDATES = [
  path.join(MODULE_ROOT, 'brief', 'golden-vectors', 'valid-corpus.pem'),
  path.join(process.cwd(), 'brief', 'golden-vectors', 'valid-corpus.pem'),
  path.join(process.cwd(), 'node_modules', 'r1-cnsa2-pki-auditor-npm', 'brief', 'golden-vectors', 'valid-corpus.pem'),
  path.join(process.cwd(), 'node_modules', 'r1-cnsa2-pki-auditor-npm', 'examples', 'valid-corpus.pem'),
  path.join(__dirname, 'valid-corpus.pem'),
  path.join(__dirname, '..', 'examples', 'valid-corpus.pem'),
];
const CORPUS = CORPUS_CANDIDATES.find(p => fs.existsSync(p));
const DEADLINE = '2026-11-14';
const SCAN_DATE = '2026-11-14';

async function main() {
  console.error('--- Running Quickstart ---');
  if (!CORPUS) {
    console.error('No corpus file found among candidates:', CORPUS_CANDIDATES);
    process.exit(1);
  }
  try {
    const result = await auditEstate({
      paths: [CORPUS],
      deadline: DEADLINE,
      scanDate: SCAN_DATE,
    });

    if (result.summary.conformant !== 1 || result.summary.errors !== 0) {
      console.error('Assertion Failed: Conformant count is not 1 or errors is not 0.');
      process.exit(1);
    }

    console.log('summary:', JSON.stringify(result.summary, null, 2));
    console.log('quickstart OK');
  } catch (err) {
    console.error('Error during auditEstate:', err.message);
    console.error('Error code:', err.code);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Unhandled error:', err.message);
  process.exit(1);
});
