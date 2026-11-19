'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { pemToDer } = require('./serialization.js');

const DEFAULT_MAX_FILE_BYTES = 10_000_000;
const DEFAULT_MAX_FILES = 100_000;

// CNSA 2.0 strength floor: an OID whose registry category is below 5 is
// disallowed under the cnsa2.0 profile (spec §1.1).
const CNSA2_CATEGORY_FLOOR = 5;

// NIST CSOR arcs backing the registry's "sigAlgs N" / "kems N" labels
// (FIPS 204 ML-DSA = 2.16.840.1.101.3.4.3.{17,18,19},
//  FIPS 205 SLH-DSA = 2.16.840.1.101.3.4.3.{20..36},
//  FIPS 203 ML-KEM  = 2.16.840.1.101.3.4.4.{1,2,3}).
// Confirmed against the bundled golden corpus: its ML-DSA-87 certificate
// reports signatureAlgorithmOid 2.16.840.1.101.3.4.3.19, which is the
// registry row labelled "sigAlgs 19".
const OID_ARC_PREFIX = { sigAlgs: '2.16.840.1.101.3.4.3.', kems: '2.16.840.1.101.3.4.4.' };

// ISO 'YYYY-MM-DD' naming a real calendar day (spec §1.6/§2). Pure integer
// math — Date.UTC would misread years 00-99 as 1900-1999, so no Date here.
function isRealCalendarDay(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day >= 1 && day <= daysInMonth[month - 1];
}

function toScanDate(value) {
  if (value === undefined) {
    return new Date().toISOString().slice(0, 10);
  }
  if (typeof value !== 'string' || !isRealCalendarDay(value)) {
    throw makeError('E_TYPE', 'scanDate must be an ISO YYYY-MM-DD string naming a real calendar day');
  }
  return value;
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeDeadline(deadline) {
  if (deadline === undefined || deadline === null) {
    throw makeError('E_TYPE', 'deadline is required');
  }
  if (deadline instanceof Date) {
    if (Number.isNaN(deadline.getTime())) {
      throw makeError('E_TYPE', 'deadline must be a valid Date');
    }
    return deadline.toISOString().slice(0, 10);
  }
  if (typeof deadline === 'string') {
    if (!DATE_RE.test(deadline)) {
      throw makeError('E_TYPE', 'deadline must be ISO YYYY-MM-DD string or Date');
    }
    return deadline;
  }
  throw makeError('E_TYPE', 'deadline must be a Date or ISO YYYY-MM-DD string');
}

function validateProfile(profile) {
  if (profile === undefined) return 'cnsa2.0';
  if (typeof profile !== 'string') {
    throw makeError('E_TYPE', 'profile must be a string');
  }
  const p = profile.toLowerCase();
  const allowed = new Set(['cnsa2.0', 'cnsa-2.0', 'fips-140-2', 'fips1402']);
  if (!allowed.has(p)) {
    throw makeError('E_TYPE', `unsupported profile: ${profile}`);
  }
  return p;
}

function validateMaxFiles(value) {
  if (value === undefined) return DEFAULT_MAX_FILES;
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw makeError('E_TYPE', 'maxFiles must be a positive integer');
  }
  return value;
}

function validateMaxFileBytes(value) {
  if (value === undefined) return DEFAULT_MAX_FILE_BYTES;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw makeError('E_TYPE', 'maxFileBytes must be a positive number');
  }
  return value;
}

// ---------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------

// A walk that would exceed `maxFiles` aborts as soon as the (maxFiles+1)-th
// file is reached, so a huge estate never has to be fully enumerated first
// (spec §1.8 / E19). The message is the CLI contract: /exceeds --max-files/.
function makeWalker(maxFiles) {
  const files = [];

  function add(file) {
    files.push(file);
    if (files.length > maxFiles) {
      throw makeError(
        'E_SIZE',
        `exceeds --max-files (${maxFiles}); aborting at ${file}`
      );
    }
  }

  function walk(inputPath) {
    const st = fs.statSync(inputPath);
    if (st.isDirectory()) {
      const entries = fs.readdirSync(inputPath, { withFileTypes: true });
      for (const e of entries) {
        const full = path.join(inputPath, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile()) add(full);
        // Symlinks are not followed in this slice; E13 owns loop detection.
      }
      return;
    }
    if (st.isFile()) add(inputPath);
  }

  return { walk, files };
}

// Kept uncapped for callers that only need enumeration (src/streaming.js).
function collectFiles(inputPath) {
  const { walk, files } = makeWalker(Infinity);
  walk(inputPath);
  return files;
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

function loadRegistry(registryPath) {
  let file;
  if (registryPath) {
    file = registryPath;
  } else {
    // Load built-in registry: check local package registry or golden corpus
    const localRegistryPath = path.join(path.dirname(__filename), 'registry.json');
    const builtinRegistryPath = path.join(path.dirname(__filename), '..', 'brief', 'golden-vectors', 'pqc-oid-registry.json');
    if (fs.existsSync(builtinRegistryPath)) {
      file = builtinRegistryPath;
    } else if (fs.existsSync(localRegistryPath)) {
      file = localRegistryPath;
    } else {
      file = builtinRegistryPath;
    }
  }
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw makeError('E_TYPE', `malformed registry ${file}: ${err.message}`);
  }
  for (const bucket of ['ml_dsa_oids', 'ml_kem_oids', 'slh_dsa_oids', 'classical_oids']) {
    if (!raw[bucket] || typeof raw[bucket] !== 'object') {
      throw makeError('E_TYPE', `malformed registry ${file}: missing ${bucket}`);
    }
  }
  return raw;
}

function entryOid(entry) {
  if (typeof entry.arc === 'string' && /^\d+(\.\d+)+$/.test(entry.arc)) return entry.arc;
  const m = /^(sigAlgs|kems)\s+(\d+)$/.exec(entry.arc || '');
  if (!m) return null;
  return OID_ARC_PREFIX[m[1]] + m[2];
}

function buildIndex(registry) {
  const index = new Map();
  for (const bucket of ['ml_dsa_oids', 'ml_kem_oids', 'slh_dsa_oids', 'classical_oids']) {
    for (const entry of Object.values(registry[bucket])) {
      const oid = entryOid(entry);
      if (oid) index.set(oid, entry);
    }
  }
  return index;
}

// ---------------------------------------------------------------------------
// Per-certificate evaluation
// ---------------------------------------------------------------------------

function readCertificate(file, format) {
  if (format === 'der') {
    return new crypto.X509Certificate(fs.readFileSync(file));
  }
  return new crypto.X509Certificate(pemToDer(fs.readFileSync(file, 'utf8')));
}

function hasLeadingZeroOid(oid) {
  if (typeof oid !== 'string' || !oid) return false;
  const parts = oid.split('.');
  return parts.some((p, i) => (i === 0 && p === '0') || /^0\d/.test(p));
}

function verdictFor(cert, ctx) {
  const sha256 = crypto.createHash('sha256').update(cert.raw).digest('hex');
  const oid = cert.signatureAlgorithmOid || '';
  if (hasLeadingZeroOid(oid)) {
    throw makeError('E_TYPE', `leading-zero OID rejected: ${oid}`);
  }
  const entry = ctx.index.get(oid);
  const notAfterDay = cert.validToDate
    ? cert.validToDate.toISOString().slice(0, 10)
    : '';
  const notBeforeIso = cert.validFromDate ? cert.validFromDate.toISOString() : '';
  const notAfterIso = cert.validToDate ? cert.validToDate.toISOString() : '';

  let status;
  let reason;

  if (notAfterDay && notAfterDay <= ctx.scanDate) {
    // Expiry is unconditional evidence: the deadline never rescues it (§1.1).
    status = 'disallowed';
    reason = 'expired';
  } else if (!entry) {
    status = 'unknown';
    reason = 'unknown-sigalg';
  } else if (ctx.profile !== 'fips1402' && ctx.profile !== 'fips-140-2'
    && entry.category < CNSA2_CATEGORY_FLOOR) {
    status = 'disallowed';
    reason = 'weak-oid';
  } else {
    status = 'conformant';
    reason = 'meets-floor';
  }

  const verdict = {
    status,
    reason,
    evidence: {
      signatureOid: oid,
      signatureAlgorithm: String(cert.signatureAlgorithm || ''),
      category: entry ? entry.category : null,
      sha256,
      // Additive for S9 (SARIF/CBOM emission): certificate identity fields.
      subject: String(cert.subject || ''),
      issuer: String(cert.issuer || ''),
      notBefore: notBeforeIso,
      notAfter: notAfterIso,
    },
    timestamp: ctx.scanDate,
  };

  const finding = oid
    ? {
      oid,
      surface: entry && entry.category >= CNSA2_CATEGORY_FLOOR ? 'strong' : 'weak',
      deadline: ctx.deadline,
      // Signature verification and chain assembly are owned by S15; until the
      // chain is verified the finding is not marked signed.
      signed: false,
    }
    : null;

  return { verdict, finding, sha256 };
}

function emptySummary() {
  return {
    total: 0,
    conformant: 0,
    due: 0,
    deprecated: 0,
    disallowed: 0,
    unknown: 0,
    outOfScope: 0,
    skipped: 0,
    duplicates: 0,
    errors: 0,
  };
}

// ---------------------------------------------------------------------------
// Progress events (S8)
// ---------------------------------------------------------------------------

// Fire one ProgressEvent. A throwing callback aborts the audit with E_PROGRESS
// (spec §1: E_PROGRESS = 3, the progress-callback error).
function fireProgress(onProgress, ev) {
  if (typeof onProgress !== 'function') return;
  try {
    onProgress(ev);
  } catch (err) {
    const wrapped = makeError('E_PROGRESS', `onProgress threw at stage '${ev.stage}': ${err && err.message ? err.message : String(err)}`);
    wrapped.cause = err;
    throw wrapped;
  }
}

// ---------------------------------------------------------------------------
// Facade
// ---------------------------------------------------------------------------

async function auditEstate(options = {}) {
  const deadline = normalizeDeadline(options.deadline);
  const profile = validateProfile(options.profile);
  const maxFiles = validateMaxFiles(options.maxFiles);
  const maxFileBytes = validateMaxFileBytes(options.maxFileBytes);
  const scanDate = toScanDate(options.scanDate);
  const onProgress = options.onProgress;
  if (onProgress !== undefined && typeof onProgress !== 'function') {
    throw makeError('E_TYPE', 'onProgress must be a function');
  }
  const format = options.format === undefined ? 'pem' : options.format;
  if (format !== 'pem' && format !== 'der') {
    throw makeError('E_TYPE', `unsupported format: ${format}`);
  }
  if (options.pkcs12Password === '') {
    throw makeError('E_TYPE', 'pkcs12Password must not be an empty string');
  }

  const summary = emptySummary();
  const verdicts = [];
  const findings = [];

  // Resolve the estate (§1.3). An empty/absent paths list is a valid empty
  // estate, not an error (§2, E1).
  const files = [];
  if (options.paths !== undefined) {
    if (!Array.isArray(options.paths)) {
      throw makeError('E_TYPE', 'paths must be an array of strings');
    }
    const walker = makeWalker(maxFiles);
    for (const p of options.paths) {
      if (typeof p !== 'string') {
        throw makeError('E_TYPE', 'paths must be an array of strings');
      }
      try {
        walker.walk(p);
      } catch (err) {
        if (/exceeds --max-files/.test(err.message)) throw err;
        // Unreadable individual paths are skipped, never fatal for the estate.
        summary.skipped += 1;
      }
    }
    files.push(...walker.files);
  }

  // `walk` stage: enumeration is complete here, so every discovered file is
  // reported with its size (spec §1.6: `total` is set when the stage knows it).
  for (let i = 0; i < files.length; i += 1) {
    fireProgress(onProgress, { stage: 'walk', file: files[i], index: i, total: files.length });
  }

  // Byte cap across the whole estate (§1.7 / E3), before any parsing.
  let totalBytes = 0;
  for (const file of files) {
    const st = fs.statSync(file);
    totalBytes += st.size;
    if (st.size > maxFileBytes || totalBytes > maxFileBytes) {
      throw makeError('E_SIZE', `input exceeds maxFileBytes (${maxFileBytes})`);
    }
  }

  const index = buildIndex(loadRegistry(options.registryPath));
  const ctx = { index, scanDate, deadline, profile };
  const seen = new Set();
  let verdictIndex = 0;

  for (let i = 0; i < files.length; i += 1) {
    const file = files[i];
    fireProgress(onProgress, { stage: 'parse', file, index: i, total: files.length });
    let cert;
    try {
      cert = readCertificate(file, format);
    } catch (_err) {
      // Not an X.509 certificate (E2/E5): counted, not fatal.
      summary.skipped += 1;
      continue;
    }

    const sha256 = crypto.createHash('sha256').update(cert.raw).digest('hex');
    if (seen.has(sha256)) {
      summary.duplicates += 1;
      // DER-identical re-occurrence (E12): excluded from verdicts, still
      // reported to the verdict stage so consumers can track progress.
      fireProgress(onProgress, { stage: 'verdict', file, index: verdictIndex });
      verdictIndex += 1;
      continue;
    }
    seen.add(sha256);

    const { verdict, finding } = verdictFor(cert, ctx);
    verdicts.push(verdict);
    if (finding) findings.push(finding);

    summary.total += 1;
    summary[verdict.status] += 1;
    fireProgress(onProgress, { stage: 'verdict', file, index: verdictIndex });
    verdictIndex += 1;
  }

  const result = {
    summary,
    findings,
    verdicts,
    reportPath: '',
    scanDate,
  };
  fireProgress(onProgress, { stage: 'emit', index: 0 });
  fireProgress(onProgress, { stage: 'done', index: 0 });

  return result;
}

module.exports = {
  auditEstate,
  collectFiles,
  loadRegistry,
  buildIndex,
  entryOid,
  // Additive (S11): reused by src/verify.js for the single-certificate path.
  toScanDate,
  verdictFor,
};
