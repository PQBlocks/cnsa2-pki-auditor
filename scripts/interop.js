#!/usr/bin/env node
'use strict';

// S19 — [S9] OpenSSL interop harness (spec §4 Verification plan; §5 S19 slice row).
//
// For every PEM in brief/golden-vectors/, this script compares the auditor's
// verdict (in-process, via src/) with the incumbent's view
// (`openssl x509 -noout -text`) on three fields named by the spec:
//
//   1. subject OIDs     - DN attribute OIDs + values. `-text` prints DN
//                         attribute short names only, so the OIDs are read with
//                         `openssl x509 -noout -subject \
//                            -nameopt RFC2253,sep_comma_plus_space,oid`
//                         (same binary, `oid` = "OID in numerical form" per
//                         openssl-namedisplay-options(1)). The auditor side maps
//                         the same short names through the static table below.
//   2. validity window  - Not Before / Not After (second precision, UTC).
//   3. signature algorithm - the `Signature Algorithm:` name; the auditor's
//                         signatureAlgorithmOid is shown alongside for context.
//
// Decision matrix per file:
//   auditor verdict + openssl ok   -> field-by-field comparison
//   auditor skipped + openssl fails -> agreement "both-reject" (no finding)
//   exactly one side rejects        -> finding (R12 itemized), never dropped
// Every disagreement is itemized as a finding in verification/interop-<date>.md.
//
// API (require('./interop.js')):
//   collectPemFiles(directory)          -> sorted absolute paths with PEM armor
//   parseOpensslText(text)              -> { signatureAlgorithm, signatureAlgorithms,
//                                           subject, issuer, notBefore, notAfter }
//   parseOpensslOidSubject(text)        -> "2.5.4.3=value,..." (dotted form)
//   dnToOidForm(dn)                     -> DN rendered with dotted attribute OIDs
//   diffEvidence(auditorEvidence, opensslFields) -> [finding]
//   comparePem(file, {scanDate, deadline})      -> per-file comparison (async)
//   runInterop({directory, scanDate, deadline, out}) -> { result, reportPath } (async)
//
// CLI: node scripts/interop.js [directory] [--scan-date YYYY-MM-DD]
//      [--deadline YYYY-MM-DD] [--out <path>]
// Exit 0 = harness completed (inspect the report for disagreements);
// exit 1 = harness error (bad input, openssl missing, unwritable out path).

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { auditEstate } = require('../src/audit-estate.js');

const LANE = path.resolve(__dirname, '..');
const DEFAULT_DIRECTORY = path.join(LANE, 'brief', 'golden-vectors');
const DEFAULT_DEADLINE = '2026-12-31';
const OPENSSL_VERSION = () => execFileSync('openssl', ['version'], { encoding: 'utf8' }).trim();

function makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function failType(message) {
  throw makeError('E_TYPE', message);
}

// ---------------------------------------------------------------------------
// PEM enumeration
// ---------------------------------------------------------------------------

const PEM_ARMOR = /-----BEGIN [^-]+-----/;

function collectPemFiles(directory) {
  if (typeof directory !== 'string') failType('interop: directory must be a string');
  let st = null;
  try {
    st = fs.statSync(directory);
  } catch (_err) {
    failType(`interop: directory not found: ${directory}`);
  }
  if (!st.isDirectory()) failType(`interop: not a directory: ${directory}`);

  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        let text;
        try {
          text = fs.readFileSync(full, 'utf8');
        } catch (_err) {
          // Unreadable files cannot be compared; excluded from the corpus
          // enumeration (the report lists what was examined).
          continue;
        }
        if (PEM_ARMOR.test(text)) files.push(full);
      }
    }
  };
  walk(directory);
  return files.sort();
}

// ---------------------------------------------------------------------------
// openssl -text parsing
// ---------------------------------------------------------------------------

const MONTHS = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

// "Nov 13 16:53:35 2026 GMT" -> "2026-11-13T16:53:35.000Z"
function parseOpensslDate(raw) {
  const m = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$/.exec(raw.trim());
  if (!m) failType(`interop: unparseable openssl date: ${raw}`);
  const month = MONTHS[m[1]];
  if (month === undefined) failType(`interop: unknown month in openssl date: ${raw}`);
  return new Date(Date.UTC(Number(m[6]), month, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]))).toISOString();
}

function matchLine(text, re, label) {
  const m = re.exec(text);
  if (!m) failType(`interop: openssl output missing ${label}`);
  return m[1].trim();
}

function parseOpensslText(text) {
  if (typeof text !== 'string') failType('interop: parseOpensslText expects a string');
  const signatureAlgorithms = [...text.matchAll(/Signature Algorithm:\s*([^\n]+)/g)]
    .map((m) => m[1].trim());
  if (signatureAlgorithms.length === 0) {
    failType('interop: openssl output missing Signature Algorithm');
  }
  const subject = matchLine(text, /^\s*Subject:\s*(.+)$/m, 'Subject');
  const issuer = matchLine(text, /^\s*Issuer:\s*(.+)$/m, 'Issuer');
  const notBefore = parseOpensslDate(matchLine(text, /^\s*Not Before:\s*(.+)$/m, 'Not Before'));
  const notAfter = parseOpensslDate(matchLine(text, /^\s*Not After\s*:\s*(.+)$/m, 'Not After'));
  return {
    signatureAlgorithm: signatureAlgorithms[0],
    signatureAlgorithms,
    subject,
    issuer,
    notBefore,
    notAfter,
  };
}

// ---------------------------------------------------------------------------
// DN attribute OIDs
// ---------------------------------------------------------------------------

// RFC 4514 short name -> dotted arc (subset; anything else is unmappable and
// reported, never guessed).
const DN_TYPE_OID = {
  C: '2.5.4.6',
  CN: '2.5.4.3',
  DC: '0.9.2342.19200300.100.1.25',
  E: '1.2.840.113549.1.9.1',
  UID: '0.9.2342.19200300.100.1.1',
  L: '2.5.4.7',
  O: '2.5.4.10',
  OU: '2.5.4.11',
  SERIALNUMBER: '2.5.4.5',
  ST: '2.5.4.8',
  emailAddress: '1.2.840.113549.1.9.1',
  givenName: '2.5.4.42',
  pseudonym: '2.5.4.65',
  surname: '2.5.4.4',
  title: '2.5.4.12',
};

// Split a DN on unescaped top-level commas (RFC 4514 escaping respected).
function splitDn(dn) {
  const parts = [];
  let cur = '';
  for (let i = 0; i < dn.length; i += 1) {
    const ch = dn[i];
    if (ch === '\\') { cur += ch + (dn[i + 1] || ''); i += 1; continue; }
    if (ch === ',') { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur);
  return parts.map((p) => p.trim()).filter((p) => p.length > 0);
}

// "CN=a, O=b" -> [['CN','a'],['O','b']]; values keep their escapes.
function parseDnPairs(dn, separatorNote) {
  return splitDn(dn).map((pair) => {
    const eq = pair.indexOf('=');
    if (eq === -1) failType(`interop: malformed DN attribute ${separatorNote}: ${pair}`);
    const type = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    return [type, value];
  });
}

function normalizeOidEntries(entries) {
  return entries.map(([oid, value]) => `${oid.trim()}=${value.trim()}`).join(',');
}

function dnToOidForm(dn) {
  if (typeof dn !== 'string' || dn.trim().length === 0) failType('interop: DN must be a non-empty string');
  const entries = parseDnPairs(dn, 'in DN').map(([type, value]) => {
    let oid = DN_TYPE_OID[type];
    if (!oid && /^\d+(\.\d+)+$/.test(type)) oid = type; // already dotted
    if (!oid) failType(`interop: unmappable DN attribute type: ${type}`);
    return [oid, value];
  });
  return normalizeOidEntries(entries);
}

// "subject=2.5.4.3=test-auditor-cert" (RFC2253,oid nameopt) -> dotted form.
function parseOpensslOidSubject(text) {
  if (typeof text !== 'string') failType('interop: parseOpensslOidSubject expects a string');
  const m = /^subject=\s*(.+)$/m.exec(text);
  if (!m) failType('interop: openssl oid output missing subject= line');
  const entries = parseDnPairs(m[1], 'in openssl oid output').map(([type, value]) => {
    if (!/^\d+(\.\d+)+$/.test(type)) {
      failType(`interop: expected dotted OID in openssl oid output, got: ${type}`);
    }
    return [type, value];
  });
  return normalizeOidEntries(entries);
}

// ---------------------------------------------------------------------------
// Field comparison (pure)
// ---------------------------------------------------------------------------

function diffEvidence(auditorEvidence, opensslFields) {
  if (!auditorEvidence || typeof auditorEvidence !== 'object') {
    failType('interop: auditorEvidence must be an object');
  }
  if (!opensslFields || typeof opensslFields !== 'object') {
    failType('interop: opensslFields must be an object');
  }
  const findings = [];
  const add = (field, auditor, openssl, detail) => {
    findings.push({ field, auditor: String(auditor), openssl: String(openssl), detail });
  };

  if (auditorEvidence.signatureAlgorithm !== opensslFields.signatureAlgorithm) {
    add('signatureAlgorithm', auditorEvidence.signatureAlgorithm, opensslFields.signatureAlgorithm,
      'signature algorithm name differs between auditor and openssl');
  }
  if (auditorEvidence.notBefore !== opensslFields.notBefore) {
    add('notBefore', auditorEvidence.notBefore, opensslFields.notBefore,
      'validity window start (Not Before) differs');
  }
  if (auditorEvidence.notAfter !== opensslFields.notAfter) {
    add('notAfter', auditorEvidence.notAfter, opensslFields.notAfter,
      'validity window end (Not After) differs');
  }
  if (auditorEvidence.subject !== opensslFields.subject) {
    add('subject', auditorEvidence.subject, opensslFields.subject,
      'subject DN (as printed) differs between auditor and openssl');
  }
  let auditorSubjectOids = null;
  try {
    auditorSubjectOids = dnToOidForm(auditorEvidence.subject);
  } catch (err) {
    add('subjectOids', `<unmappable: ${err.message}>`, opensslFields.subjectOid,
      'auditor subject DN carries an attribute type with no known OID mapping');
  }
  if (auditorSubjectOids !== null && auditorSubjectOids !== opensslFields.subjectOid) {
    add('subjectOids', auditorSubjectOids, opensslFields.subjectOid,
      'subject DN attribute OIDs/values differ between auditor and openssl');
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Per-file comparison
// ---------------------------------------------------------------------------

function runOpenssl(file, args) {
  return execFileSync('openssl', ['x509', '-in', file, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

const FIELDS = ['signatureAlgorithm', 'notBefore', 'notAfter', 'subject', 'subjectOids'];

async function comparePem(file, opts = {}) {
  if (typeof file !== 'string') failType('interop: comparePem expects a file path');
  const scanDate = opts.scanDate;
  const deadline = opts.deadline;
  if (scanDate !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(scanDate)) {
    failType('interop: scanDate must be ISO YYYY-MM-DD');
  }
  if (deadline !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(deadline)) {
    failType('interop: deadline must be ISO YYYY-MM-DD');
  }

  const outcome = { file, disagreements: [], agreements: [] };

  // Incumbent side.
  let openssl = null;
  let opensslError = null;
  try {
    const text = runOpenssl(file, ['-noout', '-text']);
    openssl = parseOpensslText(text);
    openssl.subjectOid = parseOpensslOidSubject(
      runOpenssl(file, ['-noout', '-subject', '-nameopt', 'RFC2253,sep_comma_plus_space,oid']),
    );
  } catch (err) {
    const stderr = err.stderr ? String(err.stderr).trim() : '';
    const firstLine = stderr.split('\n')[0] || (err.message ? String(err.message).split('\n')[0] : String(err));
    const extra = stderr.split('\n').length > 1 ? ` [... ${stderr.split('\n').length - 1} more openssl stderr line(s) omitted]` : '';
    opensslError = firstLine + extra;
  }
  outcome.openssl = openssl
    ? { ok: true, ...openssl }
    : { ok: false, error: opensslError || 'openssl x509 failed' };

  // Auditor side.
  const audit = await auditEstate({ paths: [file], deadline, scanDate });
  if (audit.verdicts.length === 0) {
    outcome.auditor = { outcome: 'skipped', summary: audit.summary };
  } else {
    const verdict = audit.verdicts[0];
    outcome.auditor = { outcome: 'verdict', verdict };
  }

  if (outcome.auditor.outcome === 'skipped' && !outcome.openssl.ok) {
    outcome.agreement = 'both-reject';
    return outcome;
  }
  if (outcome.auditor.outcome === 'skipped' && outcome.openssl.ok) {
    outcome.agreement = 'disagreement';
    outcome.disagreements.push({
      field: 'certificate-acceptance',
      auditor: 'skipped (not an X.509 certificate)',
      openssl: 'parsed as a certificate',
      detail: 'auditor rejected the file but the incumbent accepted it',
    });
    return outcome;
  }
  if (outcome.auditor.outcome === 'verdict' && !outcome.openssl.ok) {
    outcome.agreement = 'disagreement';
    outcome.disagreements.push({
      field: 'certificate-acceptance',
      auditor: 'verdict (parsed as a certificate)',
      openssl: `rejected: ${outcome.openssl.error}`,
      detail: 'auditor accepted the file but the incumbent rejected it',
    });
    return outcome;
  }

  const disagreements = diffEvidence(outcome.auditor.verdict.evidence, outcome.openssl);
  outcome.disagreements = disagreements;
  outcome.agreements = FIELDS.filter(
    (field) => !disagreements.some((d) => d.field === field),
  );
  outcome.agreement = disagreements.length === 0 ? 'match' : 'disagreement';
  return outcome;
}

// ---------------------------------------------------------------------------
// Report rendering
// ---------------------------------------------------------------------------

function renderReport(result) {
  const lines = [];
  lines.push(`# OpenSSL interop report — ${result.scanDate}`);
  lines.push('');
  lines.push('Generated by `node scripts/interop.js` on the bundled golden corpus.');
  lines.push('');
  lines.push('## Environment');
  lines.push('');
  lines.push(`- openssl: \`${result.opensslVersion}\``);
  lines.push(`- node: \`${process.version}\``);
  lines.push(`- corpus: \`${result.directory}\``);
  lines.push(`- auditor options: deadline \`${result.deadline}\`, scanDate \`${result.scanDate}\`, profile \`cnsa2.0\``);
  lines.push('');
  lines.push('## Commands run');
  lines.push('');
  lines.push('- `node scripts/interop.js` (this report)');
  lines.push('- `openssl x509 -in <file> -noout -text`');
  lines.push('- `openssl x509 -in <file> -noout -subject -nameopt RFC2253,sep_comma_plus_space,oid` (subject/issuer attribute OIDs; `-text` itself prints short names only)');
  lines.push('- `openssl version`');
  lines.push('');
  lines.push('## Method');
  lines.push('');
  lines.push('Each PEM-armored file in the corpus is evaluated once by the auditor (in-process, single-file estate, DER equality as-is) and once by the incumbent. Three fields are compared, per the S19 slice contract:');
  lines.push('');
  lines.push('1. **subject OIDs** — DN attribute OIDs and values, dotted form.');
  lines.push('2. **validity window** — Not Before / Not After, second precision, UTC.');
  lines.push('3. **signature algorithm** — the algorithm name (the auditor\'s signatureAlgorithmOid is shown alongside for context; openssl `-text` does not print the OID).');
  lines.push('');
  lines.push('Files that both tools reject (e.g. a private key or a CSR, which `openssl x509` refuses) are recorded as `both-reject` agreements. A file exactly one side accepts is a finding. Disagreements are itemized below as findings; none are silently dropped.');
  lines.push('');
  lines.push('## Corpus enumeration');
  lines.push('');
  for (const f of result.files) {
    lines.push(`- \`${path.relative(LANE, f.file)}\` — ${f.pemDescription}`);
  }
  lines.push('');
  lines.push('## Per-file results');
  lines.push('');
  lines.push('| file | auditor | openssl | agreement |');
  lines.push('|------|---------|---------|-----------|');
  for (const f of result.files) {
    lines.push(`| \`${path.basename(f.file)}\` | ${f.auditor.outcome}${f.auditor.verdict ? ` (${f.auditor.verdict.status})` : ''} | ${f.openssl.ok ? 'parsed' : 'rejected'} | ${f.agreement} |`);
  }
  lines.push('');
  lines.push('## Extracted fields');
  lines.push('');
  for (const f of result.files) {
    lines.push(`### \`${path.basename(f.file)}\``);
    lines.push('');
    if (!f.openssl.ok) {
      lines.push(`- openssl: rejected — \`${f.openssl.error}\``);
    } else {
      lines.push(`- openssl signatureAlgorithm: \`${f.openssl.signatureAlgorithm}\``);
      if (f.openssl.signatureAlgorithms.length > 1 && new Set(f.openssl.signatureAlgorithms).size > 1) {
        lines.push(`- openssl anomaly: Signature Algorithm occurrences disagree within \`-text\` (${f.openssl.signatureAlgorithms.join(' / ')})`);
      }
      lines.push(`- openssl subject: \`${f.openssl.subject}\` (OIDs: \`${f.openssl.subjectOid}\`)`);
      lines.push(`- openssl issuer: \`${f.openssl.issuer}\``);
      lines.push(`- openssl validity: ${f.openssl.notBefore} → ${f.openssl.notAfter}`);
    }
    if (f.auditor.outcome === 'verdict') {
      const e = f.auditor.verdict.evidence;
      lines.push(`- auditor verdict: \`${f.auditor.verdict.status}\` (reason \`${f.auditor.verdict.reason}\`)`);
      lines.push(`- auditor signatureAlgorithm: \`${e.signatureAlgorithm}\` (oid \`${e.signatureOid}\`)`);
      lines.push(`- auditor subject: \`${e.subject}\``);
      lines.push(`- auditor validity: ${e.notBefore} → ${e.notAfter}`);
    } else {
      lines.push('- auditor: file skipped (not an X.509 certificate)');
    }
    lines.push('');
  }
  lines.push('## Disagreements (findings)');
  lines.push('');
  if (result.summary.disagreements === 0) {
    lines.push('0 disagreements between the auditor and the incumbent on the bundled corpus.');
    lines.push('');
  } else {
    lines.push(`${result.summary.disagreements} disagreement(s), itemized (R12):`);
    lines.push('');
    let n = 0;
    for (const f of result.files) {
      for (const d of f.disagreements) {
        n += 1;
        lines.push(`### F-${n} — \`${path.basename(f.file)}\` — ${d.field}`);
        lines.push('');
        lines.push(`- auditor: \`${d.auditor}\``);
        lines.push(`- openssl: \`${d.openssl}\``);
        lines.push(`- detail: ${d.detail}`);
        lines.push('');
      }
    }
  }
  lines.push('## Summary');
  lines.push('');
  lines.push(`- files examined (PEM-armored): ${result.summary.files}`);
  lines.push(`- certificates compared: ${result.summary.certsCompared}`);
  lines.push(`- both-reject agreements: ${result.summary.bothReject}`);
  lines.push(`- disagreements: ${result.summary.disagreements}`);
  lines.push('');
  lines.push('## Scope note');
  lines.push('');
  lines.push('This interop check covers the subject DN attribute OIDs, the validity window and the signature algorithm name only. It does not verify certificate signatures against the claimed algorithm (that is slice S15), does not build chains, and does not assert anything about files outside `brief/golden-vectors/`. It makes no claim beyond the comparisons recorded above.');
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function describePem(file) {
  const base = path.basename(file);
  if (base.endsWith('.pem')) return 'PEM certificate bundle';
  if (base.endsWith('.csr')) return 'PKCS#10 certificate request';
  if (base.endsWith('.key')) return 'private key';
  return 'PEM-armored file';
}

async function runInterop(opts = {}) {
  const directory = opts.directory || DEFAULT_DIRECTORY;
  const scanDate = opts.scanDate || new Date().toISOString().slice(0, 10);
  const deadline = opts.deadline || DEFAULT_DEADLINE;
  const out = opts.out || path.join(LANE, 'verification', `interop-${scanDate}.md`);

  if (typeof directory !== 'string' || !fs.existsSync(directory) || !fs.statSync(directory).isDirectory()) {
    failType(`interop: directory not found: ${directory}`);
  }
  const pemFiles = collectPemFiles(directory);
  const files = [];
  for (const file of pemFiles) {
    const comparison = await comparePem(file, { scanDate, deadline });
    files.push({ ...comparison, pemDescription: describePem(file) });
  }

  const summary = {
    files: files.length,
    certsCompared: files.filter((f) => f.auditor.outcome === 'verdict').length,
    bothReject: files.filter((f) => f.agreement === 'both-reject').length,
    disagreements: files.reduce((acc, f) => acc + f.disagreements.length, 0),
  };

  const result = {
    scanDate,
    deadline,
    directory,
    opensslVersion: OPENSSL_VERSION(),
    files,
    summary,
  };
  const report = renderReport(result);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, report);
  return { result, reportPath: out };
}

function main(argv) {
  const args = [...argv];
  const positional = [];
  const flags = {};
  while (args.length > 0) {
    const arg = args.shift();
    if (arg === '--scan-date') flags.scanDate = args.shift();
    else if (arg === '--deadline') flags.deadline = args.shift();
    else if (arg === '--out') flags.out = args.shift();
    else if (arg === '--help' || arg === '-h') {
      console.log('usage: node scripts/interop.js [directory] [--scan-date YYYY-MM-DD] [--deadline YYYY-MM-DD] [--out path]');
      return 0;
    } else if (arg.startsWith('--')) {
      console.error(`interop: unknown flag ${arg}`);
      return 1;
    } else positional.push(arg);
  }
  const directory = positional[0] || DEFAULT_DIRECTORY;

  runInterop({ directory, ...flags }).then(({ result, reportPath }) => {
    console.log(`interop: examined ${result.summary.files} PEM file(s); ${result.summary.certsCompared} certificate(s) compared; ${result.summary.disagreements} disagreement(s)`);
    console.log(`interop: report written to ${reportPath}`);
  }).catch((err) => {
    console.error(`interop: ${err && err.message ? err.message : String(err)}`);
    process.exitCode = 1;
  });
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  collectPemFiles,
  parseOpensslText,
  parseOpensslOidSubject,
  dnToOidForm,
  diffEvidence,
  comparePem,
  runInterop,
  renderReport,
  DEFAULT_DIRECTORY,
  DEFAULT_DEADLINE,
};
