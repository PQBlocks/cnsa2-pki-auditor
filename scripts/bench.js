#!/usr/bin/env node
'use strict';

// S10 — [S6] Benchmark: auditor vs OpenSSL incumbent shell loop (spec §6 Benchmark;
// S10 slice row; VALUE-CASE §4 kill corpus; R12 honest reporting).
//
// The 200-certificate tier mirrors the VALUE-CASE kill-corpus composition:
//   40 RSA-2048, 40 ECDSA-P256, 40 ML-DSA-65, 40 ML-DSA-87,
//   20 hybrid (classical EC key signed by an ML-DSA-87 issuer),
//   20 expired (notBefore 2020-01-01, notAfter 2021-01-01).
// Sizes 50/100/200/400 keep the same proportions. All certificates are
// generated with the local OpenSSL 3.6.5. The harness is deterministic in
// composition and reuses a cached corpus (bench/corpus/<size>/) whose
// MANIFEST.json records sha256 per file; key material is not seedable, so
// byte-identical certs are not promised.
//
// API (require('./bench.js')):
//   KILL_TIER_COUNTS, composeTier(size), median(samples), formatTable(rows),
//   prepareIssuers(dir, opts), makeCertificate(kind, index, dir, issuers),
//   generateCorpus(dir, size), runBenchmark(opts)

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawnSync } = require('node:child_process');

const LANE = path.resolve(__dirname, '..');
const CLI = path.join(LANE, 'bin', 'cnsa2-pki-audit');
const DEADLINE = '2026-12-31';
const SCAN_DATE = '2026-11-14';

// Kill-corpus composition (VALUE-CASE §4 / spec §6): 20/20/20/20/10/10 %.
const KILL_TIER_COUNTS = Object.freeze({
  rsa: 40, ecdsa: 40, mldsa65: 40, mldsa87: 40, hybrid: 20, expired: 20,
});
const COMPOSITION_ORDER = ['rsa', 'ecdsa', 'mldsa65', 'mldsa87', 'hybrid', 'expired'];
const COMPOSITION_WEIGHTS = { rsa: 0.20, ecdsa: 0.20, mldsa65: 0.20, mldsa87: 0.20, hybrid: 0.10, expired: 0.10 };

function makeTypeError(message) {
  const err = new Error(message);
  err.code = 'E_TYPE';
  return err;
}

function composeTier(size) {
  if (typeof size !== 'number' || !Number.isInteger(size) || size < 1) {
    throw makeTypeError('composeTier expects a positive integer size');
  }
  // Largest-remainder apportionment, deterministic order, sums exactly to size.
  const raw = COMPOSITION_ORDER.map((k) => size * COMPOSITION_WEIGHTS[k]);
  const floor = raw.map(Math.floor);
  let remainder = size - floor.reduce((a, b) => a + b, 0);
  const order = raw.map((r, i) => [r - Math.floor(r), i]).sort((a, b) => (b[0] - a[0]) || (a[1] - b[1]));
  for (const [, i] of order) {
    if (remainder === 0) break;
    floor[i] += 1;
    remainder -= 1;
  }
  const tier = {};
  COMPOSITION_ORDER.forEach((k, i) => { tier[k] = floor[i]; });
  return tier;
}

function median(samples) {
  if (!Array.isArray(samples) || samples.length === 0) {
    throw makeTypeError('median expects a non-empty array of samples');
  }
  for (const s of samples) {
    if (typeof s !== 'number' || Number.isNaN(s) || !Number.isFinite(s)) {
      throw makeTypeError('median expects only finite numbers');
    }
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function formatTable(rows) {
  const header = 'size | auditor_median_ms | openssl_median_ms | auditor_rss_mib | speedup';
  const body = rows.map((r) => [
    r.size,
    r.auditorMedianMs.toFixed(2),
    r.opensslMedianMs.toFixed(2),
    r.auditorRssMiB.toFixed(2),
    r.speedup.toFixed(2),
  ].join(' | '));
  return [header, ...body].join('\n');
}

function opensslBin(opts) {
  return (opts && opts.opensslPath) || 'openssl';
}

function runOrThrow(bin, args, opts) {
  const out = spawnSync(bin, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...(opts || {}) });
  if (out.error || out.status !== 0) {
    const detail = out.error ? out.error.message : String(out.stderr || '').trim();
    throw makeTypeError(`openssl invocation failed (${bin} ${args.join(' ')}): ${detail}`);
  }
  return String(out.stdout || '');
}

/** Create the issuer keypair + self-signed ML-DSA-87 issuer certificate used
 * for hybrid (classical-key, ML-DSA-signed) leaves. */
function prepareIssuers(dir, opts) {
  fs.mkdirSync(dir, { recursive: true });
  const opensslPath = opensslBin(opts);
  // Fail loudly and early if the binary is absent (R2: no silent fallback).
  runOrThrow(opensslPath, ['version']);
  const key = path.join(dir, 'issuer-ml-dsa-87.key');
  const crt = path.join(dir, 'issuer-ml-dsa-87.crt');
  if (!fs.existsSync(crt)) {
    runOrThrow(opensslPath, ['genpkey', '-algorithm', 'ML-DSA-87', '-out', key]);
    runOrThrow(opensslPath, ['req', '-x509', '-new', '-key', key, '-days', '3650', '-subj', '/CN=bench-ml-dsa-87-issuer', '-out', crt]);
  }
  return { opensslPath, mlDsa87: { keyPath: key, certPath: crt } };
}

let HYBRID_SERIAL = 1000;

/** Generate one certificate of `kind`. Returns { kind, file, sha256 }. */
function makeCertificate(kind, index, dir, issuers) {
  const opensslPath = issuers.opensslPath;
  const name = `bench-${String(index).padStart(5, '0')}-${kind}`;
  const key = path.join(dir, `${name}.key`);
  const file = path.join(dir, `${name}.pem`);
  switch (kind) {
    case 'rsa':
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', key]);
      runOrThrow(opensslPath, ['req', '-x509', '-new', '-key', key, '-days', '730', '-subj', `/CN=${name}`, '-out', file]);
      break;
    case 'ecdsa':
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', key]);
      runOrThrow(opensslPath, ['req', '-x509', '-new', '-key', key, '-days', '730', '-subj', `/CN=${name}`, '-out', file]);
      break;
    case 'mldsa65':
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'ML-DSA-65', '-out', key]);
      runOrThrow(opensslPath, ['req', '-x509', '-new', '-key', key, '-days', '730', '-subj', `/CN=${name}`, '-out', file]);
      break;
    case 'mldsa87':
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'ML-DSA-87', '-out', key]);
      runOrThrow(opensslPath, ['req', '-x509', '-new', '-key', key, '-days', '730', '-subj', `/CN=${name}`, '-out', file]);
      break;
    case 'hybrid': {
      // Classical EC key, ML-DSA-87 signature (CNSA 2.0 hybrid profile).
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', key]);
      const csr = path.join(dir, `${name}.csr`);
      runOrThrow(opensslPath, ['req', '-new', '-key', key, '-subj', `/CN=${name}`, '-out', csr]);
      HYBRID_SERIAL += 1;
      runOrThrow(opensslPath, [
        'x509', '-req', '-in', csr,
        '-CA', issuers.mlDsa87.certPath, '-CAkey', issuers.mlDsa87.keyPath,
        '-set_serial', String(HYBRID_SERIAL), '-days', '730',
        '-out', file,
      ]);
      fs.rmSync(csr, { force: true });
      break;
    }
    case 'expired':
      runOrThrow(opensslPath, ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', key]);
      runOrThrow(opensslPath, [
        'req', '-x509', '-new', '-key', key,
        '-not_before', '20200101000000Z', '-not_after', '20210101000000Z',
        '-subj', `/CN=${name}`, '-out', file,
      ]);
      break;
    default:
      throw makeTypeError(`unknown certificate kind: ${kind}`);
  }
  fs.rmSync(key, { force: true });
  return { kind, file, sha256: sha256File(file) };
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/** Deterministic-composition corpus with sha256 MANIFEST.json, cached on disk. */
function generateCorpus(dir, size) {
  if (typeof size !== 'number' || !Number.isInteger(size) || size < 1) {
    throw makeTypeError('generateCorpus expects a positive integer size');
  }
  fs.mkdirSync(dir, { recursive: true });
  const manifestPath = path.join(dir, 'MANIFEST.json');
  const cached = fs.existsSync(manifestPath)
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : null;
  if (cached && Array.isArray(cached.files) && cached.files.length === size) {
    const digest = digestOf(cached.files);
    return { generated: false, files: cached.files, manifestPath, digest, composition: cached.composition };
  }
  // Cold start: wipe any partial/stale output so the composition is exact.
  for (const f of fs.readdirSync(dir)) fs.rmSync(path.join(dir, f), { force: true, recursive: true });
  const issuers = prepareIssuers(dir);
  const composition = composeTier(size);
  const files = [];
  let index = 0;
  for (const kind of COMPOSITION_ORDER) {
    for (let k = 0; k < composition[kind]; k += 1) {
      index += 1;
      const made = makeCertificate(kind, index, dir, issuers);
      files.push({ name: path.basename(made.file), sha256: made.sha256, kind });
    }
  }
  const manifest = { size, composition, files };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  return { generated: true, files, manifestPath, digest: digestOf(files), composition };
}

function digestOf(files) {
  return crypto.createHash('sha256')
    .update(files.map((f) => f.sha256).sort().join('\n'))
    .digest('hex');
}

function timingRun(fn) {
  const started = process.hrtime.bigint();
  const rc = fn();
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  if (rc !== 0) throw makeTypeError(`timed subprocess exited with status ${rc}`);
  return ms;
}

function timeAuditor(dir) {
  return timingRun(() => spawnSync(process.execPath, [
    CLI, 'scan', dir, '--deadline', DEADLINE, '--scan-date', SCAN_DATE, '--format', 'json',
  ], { stdio: 'ignore' }).status);
}

function auditorRssMiB(dir) {
  const out = execFileSync('python3', ['-c', `
import resource, subprocess, sys
subprocess.run([sys.argv[1], *sys.argv[2:]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
`, process.execPath, CLI, 'scan', dir, '--deadline', DEADLINE, '--scan-date', SCAN_DATE, '--format', 'json'], { encoding: 'utf8' });
  return Number(out.trim()) / 1024; // ru_maxrss is KiB on Linux
}

function timeOpensslLoop(dir) {
  return timingRun(() => spawnSync('bash', [
    '-c', `for f in "${dir}"/*.pem; do openssl x509 -in "$f" -noout -text > /dev/null; done`,
  ], { stdio: 'ignore' }).status);
}

function runBenchmark(opts) {
  const options = opts || {};
  const sizes = options.sizes === undefined ? [50, 100, 200, 400] : options.sizes;
  const reps = options.reps === undefined ? 3 : options.reps;
  const write = options.write !== false;
  const corpusRoot = options.corpusRoot || path.join(LANE, 'bench', 'corpus');
  const outDir = options.outDir || path.join(LANE, 'bench');
  const date = options.date || new Date().toISOString().slice(0, 10);

  if (!Array.isArray(sizes) || sizes.length === 0) {
    throw makeTypeError('runBenchmark: sizes must be a non-empty array');
  }
  for (const s of sizes) {
    if (typeof s !== 'number' || !Number.isInteger(s) || s < 1) {
      throw makeTypeError('runBenchmark: sizes must be positive integers');
    }
  }
  if (typeof reps !== 'number' || !Number.isInteger(reps) || reps < 1) {
    throw makeTypeError('runBenchmark: reps must be a positive integer');
  }

  const rows = [];
  const raw = [];
  const corpora = [];
  for (const size of sizes) {
    const corpus = generateCorpus(path.join(corpusRoot, String(size)), size);
    corpora.push({ size, digest: corpus.digest, files: corpus.files.length, generated: corpus.generated, composition: corpus.composition });

    const auditorMs = [];
    const opensslMs = [];
    for (let r = 0; r < reps; r += 1) auditorMs.push(timeAuditor(path.join(corpusRoot, String(size))));
    for (let r = 0; r < reps; r += 1) opensslMs.push(timeOpensslLoop(path.join(corpusRoot, String(size))));
    const auditorMedianMs = median(auditorMs);
    const opensslMedianMs = median(opensslMs);
    const rssMiB = auditorRssMiB(path.join(corpusRoot, String(size)));
    rows.push({
      size,
      auditorMedianMs,
      opensslMedianMs,
      auditorRssMiB: rssMiB,
      speedup: opensslMedianMs / auditorMedianMs,
    });
    raw.push({ size, auditorMs, opensslMs });
  }

  const result = { rows, raw, corpora, date };
  if (write) {
    fs.mkdirSync(outDir, { recursive: true });
    const md = renderMarkdown(result);
    fs.writeFileSync(path.join(outDir, `bench-${date}.md`), md);
    fs.writeFileSync(path.join(outDir, `bench-${date}.json`), JSON.stringify(result, null, 2));
  }
  return result;
}

function renderMarkdown(result) {
  const { rows, raw, corpora, date } = result;
  const reps = raw[0] ? raw[0].auditorMs.length : 0;
  const lines = [
    `# Bench — auditor vs OpenSSL incumbent (${date})`,
    '',
    `Environment: node ${process.version}; OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026); ${process.platform}/${process.arch}; single machine, same corpus bytes for both.`,
    'Corpus: synthetic OpenSSL 3.6.5 self-signed certificates mirroring the VALUE-CASE §4 kill-corpus composition (RSA-2048 / ECDSA-P256 / ML-DSA-65 / ML-DSA-87 / hybrid EC-key-signed-by-ML-DSA-87 / expired 2020-2021).',
    'Method: median of repetitions; openssl incumbent command: for f in <size>/*.pem; do openssl x509 -in "$f" -noout -text; done; auditor command: bin/cnsa2-pki-audit scan <size> --deadline ' + DEADLINE + ' --scan-date ' + SCAN_DATE + ' --format json. RSS: python3 resource.getrusage(RUSAGE_CHILDREN).ru_maxrss of the auditor child (MiB).',
    '',
    formatTable(rows),
    '',
    '## Raw samples — auditor',
    ...raw.map((r) => `- size ${r.size}: [${r.auditorMs.map((x) => x.toFixed(1)).join(', ')}]`),
    '',
    '## Raw samples — OpenSSL shell loop',
    ...raw.map((r) => `- size ${r.size}: [${r.opensslMs.map((x) => x.toFixed(1)).join(', ')}]`),
    '',
    'Corpora (sha256 digests of per-file sha256, sorted):',
    ...corpora.map((c) => `- size ${c.size}: ${c.digest} (${c.files} certs, composition ${JSON.stringify(c.composition)})`),
    '',
  ];
  const shortfalls = rows.filter((r) => r.auditorMedianMs > r.opensslMedianMs).map((r) => r.size);
  lines.push(shortfalls.length === 0
    ? 'Finding: auditor median <= OpenSSL shell median at every size.'
    : `Finding (R12): auditor median exceeded the OpenSSL shell median at size(s) ${shortfalls.join(', ')} — reported, not hidden.`);
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  KILL_TIER_COUNTS,
  composeTier,
  median,
  formatTable,
  prepareIssuers,
  makeCertificate,
  generateCorpus,
  runBenchmark,
};

if (require.main === module) {
  const reps = Number(process.argv.find((a) => a.startsWith('--reps='))?.split('=')[1] || 3);
  const result = runBenchmark({ reps });
  console.log(formatTable(result.rows));
  console.log(`wrote bench/bench-${result.date}.md and bench/bench-${result.date}.json`);
}
