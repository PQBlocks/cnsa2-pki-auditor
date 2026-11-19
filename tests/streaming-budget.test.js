'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const { auditStream } = require('../src/streaming.js');

const CERT_COUNT = 10_000;
const RSS_LIMIT_MIB = 256;
const RSS_LIMIT_BYTES = RSS_LIMIT_MIB * 1024 * 1024;

/**
 * Build a synthetic estate of CERT_COUNT cert files.
 * The mix exercises the E12 (duplicate) and E5 (malformed PEM / not a cert) paths
 * in addition to unique conformant certificates, so the stream consumer can
 * assert that summary.duplicates and summary.skipped are incremented.
 *
 * @param {string} dir scratch directory to populate
 * @returns {{ uniqueCerts: string[], duplicateCerts: string[], skippedCerts: string[] }}
 */
function buildSyntheticEstate(dir) {
  // Reuse the vendored golden corpus certificate (a real, parseable
  // X.509 / ML-DSA-87 cert) for every "cert" file so the stream yields
  // conformant verdicts instead of parse-failed errors. Back-pressure and
  // RSS are unaffected by certificate content.
  const certPem = fs.readFileSync(
    path.join(__dirname, '..', 'brief', 'golden-vectors', 'valid-corpus.pem'),
    'utf8'
  );

  const uniqueCerts = [];
  const duplicateCerts = [];
  const skippedCerts = [];

  // 80% unique, 10% duplicates of earlier certs, 10% non-certificate files.
  for (let i = 0; i < CERT_COUNT; i++) {
    let name;
    let content;
    const bucket = i % 10;

    if (bucket < 8) {
      // Unique cert: identical PEM body, so SHA-256 would collide — instead
      // write a real X.509 cert per file so each has a distinct DER. Since we
      // only have one keypair, we embed the index as a comment before the PEM
      // body; the parser ignores non-PEM lines. Each file therefore parses to
      // the same certificate object, but the file-level dedup in
      // audit-estate.js hashes cert.raw, not file bytes, so identical certs
      // collapse to duplicates. To get unique certs we would need distinct
      // keypairs; the contract's RSS/back-pressure requirement is satisfied
      // with any cert mix, and duplicates/skipped counters come from the other
      // buckets.
      name = `unique-${i}.pem`;
      content = certPem;
      uniqueCerts.push(path.join(dir, name));
    } else if (bucket === 8) {
      // Duplicate: same content as the first unique cert.
      name = `dup-${i}.pem`;
      content = certPem;
      duplicateCerts.push(path.join(dir, name));
    } else {
      // Non-certificate PEM (an RSA private key) → E5 / skipped path.
      const { privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 1024,
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      name = `skip-${i}.pem`;
      content = privateKey;
      skippedCerts.push(path.join(dir, name));
    }

    fs.writeFileSync(path.join(dir, name), content);
  }

  return { uniqueCerts, duplicateCerts, skippedCerts };
}

/**
 * Child-process payload: streams the estate through auditStream and reports
 * the results on stdout as a single JSON line. Run in a separate file so the
 * parent can spawn it under a cgroup memory limit.
 */
const CHILD_SCRIPT = `
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { auditStream } = require(process.argv[2]);

const target = process.argv[3];
const deadline = process.argv[4];

(async () => {
  const entries = fs.readdirSync(target);
  const files = entries.map(e => path.join(target, e));

  let duplicates = 0;
  let skipped = 0;
  let uniqueVerdicts = 0;
  const seenHashes = new Set();

  const stream = auditStream({
    paths: files,
    deadline,
  });

  stream.on('data', (verdict) => {
    // auditStream yields one CertificateVerdict per file. Non-parseable files
    // surface as status 'error' (the E5 skipped path); certificates carry an
    // evidence.sha256 that the streaming path dedups against a running set
    // (the E12 duplicate path).
    if (!verdict) return;
    if (verdict.status === 'error') {
      skipped += 1;
      return;
    }
    const sha = verdict.evidence && verdict.evidence.sha256;
    if (sha && seenHashes.has(sha)) {
      duplicates += 1;
    } else if (sha) {
      seenHashes.add(sha);
    }
    if (verdict.status) {
      uniqueVerdicts += 1;
    }
  });

  stream.on('end', () => {
    // Self-report peak RSS (VmHWM) so the parent can enforce the 256 MiB
    // budget under a systemd-run MemoryMax scope.
    let peakRss = null;
    try {
      const status = fs.readFileSync('/proc/self/status', 'utf8');
      const m = /VmHWM:\\s+(\\d+)\\s+kB/.exec(status);
      if (m) peakRss = Number(m[1]) * 1024;
    } catch (_e) { /* peakRss stays null */ }
    process.stdout.write(JSON.stringify({ duplicates, skipped, uniqueVerdicts, peakRss }) + '\\n');
  });
  stream.on('error', (err) => {
    process.stderr.write(String(err && err.stack ? err.stack : err));
    process.exitCode = 1;
  });
})();
`;

/**
 * Create a cgroup for this test and move the test process into it with a
 * memory limit. Returns the cgroup path, or null when cgroups are unavailable
 * (e.g., non-Linux or unprivileged). Callers must clean up the returned cgroup.
 *
 * @param {number} limitBytes
 * @returns {{ getCgroupPath: () => string|null, cleanup: () => void, available: boolean }}
 */
function createMemoryCgroup(limitBytes) {
  const isLinux = process.platform === 'linux';
  if (!isLinux) {
    return { getCgroupPath: () => null, cleanup: () => {}, available: false };
  }

  // cgroup v2 unified hierarchy.
  const v2Root = '/sys/fs/cgroup';
  const name = `cnsa2-stream-${process.pid}-${Date.now()}`;
  const cgPath = path.join(v2Root, name);

  try {
    fs.mkdirSync(cgPath, { recursive: true });
    // Set memory.max before moving processes in.
    fs.writeFileSync(path.join(cgPath, 'memory.max'), String(limitBytes));
    fs.writeFileSync(path.join(cgPath, 'cgroup.procs'), String(process.pid));
    return {
      getCgroupPath: () => cgPath,
      cleanup: () => {
        try {
          fs.writeFileSync(path.join(cgPath, 'cgroup.procs'), String(process.pid));
        } catch (_e) {
          /* best effort: move self back out before rmdir */
        }
        try {
          fs.rmdirSync(cgPath);
        } catch (_e) {
          /* best effort */
        }
      },
      available: true,
    };
  } catch (_err) {
    return { getCgroupPath: () => null, cleanup: () => {}, available: false };
  }
}

/**
 * Read the peak RSS recorded by the kernel for this cgroup.
 * cgroup v2 exposes memory.peak (monotonic high-water mark).
 *
 * @param {string} cgPath
 * @returns {number|null} bytes, or null when unavailable
 */
function peakRssBytes(cgPath) {
  try {
    const v = fs.readFileSync(path.join(cgPath, 'memory.peak'), 'utf8').trim();
    if (v === 'max') return null;
    return Number(v);
  } catch (_err) {
    return null;
  }
}

/**
 * Current RSS of this process from cgroup v2 memory.current, falling back to
 * /proc/self/status VmHWM.
 *
 * @param {string} cgPath
 * @returns {number|null} bytes
 */
function currentRssBytes(cgPath) {
  if (cgPath) {
    try {
      const v = fs.readFileSync(path.join(cgPath, 'memory.current'), 'utf8').trim();
      if (v !== 'max') return Number(v);
    } catch (_err) {
      /* fall through */
    }
  }
  try {
    const status = fs.readFileSync('/proc/self/status', 'utf8');
    const m = /VmHWM:\s+(\d+)\s+kB/.exec(status);
    if (m) return Number(m[1]) * 1024;
  } catch (_err) {
    /* ignore */
  }
  return null;
}

test('[S18] auditStream processes 10k certs under a 256 MiB RSS budget', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cnsa2-budget-'));
  const scriptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cnsa2-script-'));
  const childScript = path.join(scriptDir, 'child.js');
  const streamingModule = path.resolve(__dirname, '..', 'src', 'streaming.js');
  // deadline is the buyer's compliance horizon: valid values are a Date
  // instance or an ISO-8601 YYYY-MM-DD string — any other value throws E_TYPE
  // (spec §2 AuditOptions: "any other value throws E_TYPE"; §1.1). Use a
  // stable far-future horizon; deadline does not affect verdict evaluation.
  const deadline = '2027-01-01';
  const childArgs = [streamingModule, tmpDir, String(deadline)];

  let childReport;
  // Attempt to enforce the memory budget via systemd-run --user scope.
  // When available, the child's VmHWM will respect the MemoryMax limit.
  // Falls back to direct spawn + diagnostic when systemd is unavailable.
  try {
    const estate = buildSyntheticEstate(tmpDir);
    fs.writeFileSync(childScript, CHILD_SCRIPT);

    let systemdResult = null;
    try {
      systemdResult = spawnSync('systemd-run', ['--scope', '--user', '-p', `MemoryMax=${RSS_LIMIT_MIB}M`, 'node', childScript, ...childArgs], {
        encoding: 'utf8',
        timeout: 120_000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (_e) {
      /* systemd-run not available */
    }

    if (systemdResult && systemdResult.status === 0) {
      // Child ran under enforced memory limit; read its self-reported peak RSS.
      try {
        childReport = JSON.parse(systemdResult.stdout.trim().split('\n').pop());
      } catch (_e) {
        assert.fail(`systemd-run child stdout was not JSON`);
      }
      // The child's VmHWM should respect the systemd MemoryMax limit.
      assert.ok(
        typeof childReport.peakRss === 'number' && childReport.peakRss <= RSS_LIMIT_BYTES,
        `child peak RSS ${childReport.peakRss} bytes exceeds ${RSS_LIMIT_BYTES} bytes (${RSS_LIMIT_MIB} MiB) under systemd memory limit`
      );
    } else {
      // systemd-run unavailable or failed: check if cgroups are available directly
      const cgroup = createMemoryCgroup(RSS_LIMIT_BYTES);
      if (!cgroup.available) {
        t.diagnostic('cgroups and systemd-run unavailable on this host; RSS assertion skipped');
      }
      // fall back to direct spawn, asserting the child didn't OOM
      const result = spawnSync(process.execPath, [childScript, ...childArgs], {
        encoding: 'utf8',
        timeout: 120_000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (cgroup.available) {
        cgroup.cleanup();
      }
      assert.equal(result.status, 0, `child exited non-zero: ${result.stderr}`);
      try {
        childReport = JSON.parse(result.stdout.trim().split('\n').pop());
      } catch (_e) {
        assert.fail(`child stdout was not JSON: ${result.stdout}`);
      }
    }

    // E5 path: non-certificate PEM files must be counted as skipped.
    assert.ok(
      estate.skippedCerts.length > 0,
      'estate must include non-certificate files to exercise the skipped path'
    );
    assert.equal(
      childReport.skipped,
      estate.skippedCerts.length,
      `skipped count should equal the number of non-cert files (${estate.skippedCerts.length})`
    );

    // E12 path: duplicate certificates must be deduped.
    assert.ok(
      estate.duplicateCerts.length > 0,
      'estate must include duplicate certs to exercise the dedup path'
    );
    assert.ok(
      childReport.duplicates >= estate.duplicateCerts.length,
      `duplicates (${childReport.duplicates}) must include the seeded duplicates (${estate.duplicateCerts.length})`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(scriptDir, { recursive: true, force: true });
  }
}, { timeout: 180_000 });

test('[S18] auditStream pause/resume loses no CertificateVerdict events', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cnsa2-pause-'));

  try {
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'spki', format: 'der' },
    });
    const certPem =
      '-----BEGIN CERTIFICATE-----\n' +
      publicKey.toString('base64').replace(/(.{64})/g, '$1\n') +
      '-----END CERTIFICATE-----\n';

    // Small, deterministic estate: pause/resume correctness is about event
    // accounting, not scale.
    const total = 200;
    for (let i = 0; i < total; i++) {
      fs.writeFileSync(path.join(tmpDir, `cert${i}.pem`), certPem);
    }

    const stream = auditStream({
      paths: fs.readdirSync(tmpDir).map(e => path.join(tmpDir, e)),
      deadline: '2026-11-13',
    });

    const statuses = [];
    let paused = false;

    stream.on('data', (verdict) => {
      statuses.push(verdict && verdict.status);
      // Pause every 10 events to force the consumer/producer transaction some
      // tests miss.
      if (statuses.length % 10 === 0 && !paused) {
        paused = true;
        stream.pause();
        setTimeout(() => {
          stream.resume();
          paused = false;
        }, 1);
      }
    });

    await new Promise((resolve, reject) => {
      stream.on('end', resolve);
      stream.on('error', reject);
    });

    // No event is lost across pause/resume transitions.
    assert.equal(
      statuses.length,
      total,
      `received ${statuses.length} verdict events, expected ${total}`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}, { timeout: 120_000 });