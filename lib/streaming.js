'use strict';

// S4 [P] Streaming & Buffers
// auditStream(options) -> Node.js Readable (objectMode) yielding one
// CertificateVerdict per certificate file, lazily, honoring back-pressure
// (pause/resume must never lose or duplicate events).
//
// Classification is NOT re-implemented here: each file is evaluated through
// the single certified classifier in ./audit-estate.js, so a streamed verdict
// and an estate verdict can never disagree. This module only owns lazy
// enumeration and the per-event envelope (§1 CertificateVerdict).

const fs = require('node:fs');
const crypto = require('node:crypto');
const { Readable } = require('node:stream');

const { collectFiles, auditEstate } = require('./audit-estate.js');
const { pemToDer } = require('./serialization.js');

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function todayISO() {
  return new Date().toISOString().slice(0, 10);
}

function validateOptions(options) {
  if (options.paths !== undefined) {
    if (!Array.isArray(options.paths)) {
      throw makeError('E_TYPE', 'paths must be an array of strings');
    }
    for (const p of options.paths) {
      if (typeof p !== 'string') {
        throw makeError('E_TYPE', 'paths must be an array of strings');
      }
    }
  }
  if (options.deadline !== undefined && typeof options.deadline !== 'string') {
    throw makeError('E_TYPE', 'deadline must be an ISO YYYY-MM-DD string');
  }
  if (typeof options.deadline === 'string' && !DATE_RE.test(options.deadline)) {
    throw makeError('E_TYPE', 'deadline must be an ISO YYYY-MM-DD string');
  }
  if (options.scanDate !== undefined && !DATE_RE.test(String(options.scanDate))) {
    throw makeError('E_TYPE', 'scanDate must be an ISO YYYY-MM-DD string');
  }
}

const EMPTY_DISPLAY = {
  subject: '',
  issuer: '',
  serialNumber: '',
  notBefore: '',
  notAfter: '',
  signatureAlgorithm: '',
  publicKeyAlgorithm: '',
  publicKeySize: 0,
};

function publicKeyInfo(keyObject) {
  const type = keyObject.asymmetricKeyType || 'unknown';
  const details = keyObject.asymmetricKeyDetails || {};
  let size = 0;
  if (type === 'rsa' && typeof details.modulusLength === 'number') {
    size = details.modulusLength;
  } else if (type === 'ec' && typeof details.namedCurve === 'string') {
    const m = details.namedCurve.match(/(\d+)$/);
    size = m ? Number(m[1]) : 0;
  } else if (type === 'ed25519') {
    size = 256;
  } else if (type === 'ed448') {
    size = 456;
  }
  return { algorithm: type, size };
}

async function verdictForFile(file, options, scanDate) {
  const base = {
    file,
    profile: typeof options.profile === 'string' ? options.profile : 'cnsa2.0',
    scanDate,
    timestamp: scanDate,
  };

  let cert;
  try {
    cert = new crypto.X509Certificate(pemToDer(fs.readFileSync(file, 'utf8')));
  } catch (err) {
    // Not a parseable X.509 structure (E2/E5): a loud error verdict, never a
    // silent drop.
    return { ...base, ...EMPTY_DISPLAY, status: 'error', reason: 'parse-failed', evidence: { error: String(err.message) } };
  }

  const estate = await auditEstate({
    paths: [file],
    deadline: options.deadline || scanDate,
    profile: options.profile,
    scanDate,
  });
  const verdict = estate.verdicts[0] || { status: 'unknown', reason: 'no-verdict', evidence: {} };
  const pk = publicKeyInfo(cert.publicKey);

  return {
    ...base,
    subject: String(cert.subject || ''),
    issuer: String(cert.issuer || ''),
    serialNumber: String(cert.serialNumber || ''),
    notBefore: String(cert.validFrom || ''),
    notAfter: String(cert.validTo || ''),
    signatureAlgorithm: String(cert.signatureAlgorithm || ''),
    publicKeyAlgorithm: pk.algorithm,
    publicKeySize: pk.size,
    status: verdict.status,
    reason: verdict.reason,
    evidence: verdict.evidence,
  };
}

async function* verdictGenerator(options) {
  const scanDate = typeof options.scanDate === 'string' && DATE_RE.test(options.scanDate)
    ? options.scanDate
    : todayISO();
  const files = [];
  for (const p of options.paths || []) {
    try {
      files.push(...collectFiles(p));
    } catch (_err) {
      // Unreadable path: skipped here, surfaced as zero verdicts for that path.
    }
  }
  for (const file of files) {
    yield await verdictForFile(file, options, scanDate);
  }
}

function auditStream(options = {}) {
  validateOptions(options);
  return Readable.from(verdictGenerator(options), { objectMode: true });
}

// Wiring: `verdictGenerator` is an async generator that yields one
// `verdictForFile(...)` result per input file. `Readable.from` accepts an
// async generator, so the stream emits a `CertificateVerdict` (the object
// returned by `verdictForFile`) for each file, preserving order and
// allowing pause/resume without losing or duplicating events.
module.exports = { auditStream };
