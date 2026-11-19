'use strict';

const crypto = require('node:crypto');
const { E_TYPE } = require('./errors.js');
const { loadRegistry, buildIndex, toScanDate, verdictFor } = require('./audit-estate.js');

function parseScanDate(value) {
  if (value === undefined || value === null) return toScanDate(undefined);
  return toScanDate(value);
}

function isSelfSigned(x509) {
  return x509.subject === x509.issuer;
}

function toPemStrings(input) {
  if (input == null) return [];
  const arr = Array.isArray(input) ? input : [input];
  const out = [];
  for (const item of arr) {
    if (typeof item === 'string') {
      const matches = item.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      if (matches && matches.length) out.push(...matches);
      else if (item.includes('-----BEGIN CERTIFICATE-----')) out.push(item);
    } else if (item && typeof item === 'object') {
      try {
        if (item instanceof crypto.X509Certificate) out.push(item.toString());
        else if (item.raw) out.push(new crypto.X509Certificate(item.raw).toString());
        else if (typeof item.toString === 'function') {
          const s = item.toString();
          if (s.includes('-----BEGIN CERTIFICATE-----')) out.push(s);
        }
      } catch {
        // ignore
      }
    }
  }
  return out;
}

function certFromMaterial(material) {
  if (material instanceof crypto.X509Certificate) return material;
  if (typeof material === 'string') return new crypto.X509Certificate(material);
  if (material && typeof material === 'object') {
    if (material.raw) return new crypto.X509Certificate(material.raw);
    if (typeof material.toString === 'function') {
      const s = material.toString();
      if (s.includes('-----BEGIN CERTIFICATE-----')) return new crypto.X509Certificate(s);
    }
  }
  throw new Error('unsupported cert material');
}

function collectCerts(roots, bundles) {
  const certs = [];
  const seen = new Set();
  const add = (x) => {
    try {
      const c = certFromMaterial(x);
      const fp = c.fingerprint256 || crypto.createHash('sha256').update(c.raw).digest('hex');
      if (seen.has(fp)) return;
      seen.add(fp);
      certs.push(c);
    } catch {
      // ignore invalid material
    }
  };
  for (const p of toPemStrings(roots)) add(p);
  for (const p of toPemStrings(bundles)) add(p);
  if (Array.isArray(roots)) for (const r of roots) if (r && typeof r !== 'string') add(r);
  if (Array.isArray(bundles)) for (const b of bundles) if (b && typeof b !== 'string') add(b);
  return certs;
}

function hasCertSignUsage(x509) {
  // If keyUsage extension absent, be permissive for roots; if present require cert sign.
  if (!x509.keyUsage || x509.keyUsage.length === 0) return true;
  return x509.keyUsage.includes('Certificate Sign') || x509.keyUsage.includes('Key Cert Sign') || x509.ca === true;
}

function dayOfX509(dateStr) {
  // node returns e.g. 'Nov 13 09:42:51 2027 GMT'
  return toScanDate(new Date(dateStr).toISOString().slice(0, 10));
}

function isExpired(x509, scanDate) {
  return dayOfX509(x509.validTo) <= scanDate;
}

function isNotYetValid(x509, scanDate) {
  return scanDate < dayOfX509(x509.validFrom);
}

function buildChain(leaf, pool, trustedRoots) {
  const bySubject = new Map();
  for (const c of pool) {
    const arr = bySubject.get(c.subject) || [];
    arr.push(c);
    bySubject.set(c.subject, arr);
  }
  const trustedFP = new Set(trustedRoots.map(c => c.fingerprint256));

  function dfs(current, path, depth) {
    if (depth > 20) return null;
    if (isSelfSigned(current)) {
      try { if (!current.verify(current.publicKey)) return null; } catch { return null; }
      const trusted = trustedFP.size === 0 ? true : trustedFP.has(current.fingerprint256);
      if (trusted) return { ok: true, path: [...path, current], root: current };
      return null;
    }
    const issuers = bySubject.get(current.issuer) || [];
    for (const issuer of issuers) {
      if (path.some(p => p.fingerprint256 === issuer.fingerprint256) || issuer.fingerprint256 === current.fingerprint256) continue;
      try {
        if (!current.verify(issuer.publicKey)) continue;
      } catch {
        continue;
      }
      const res = dfs(issuer, [...path, current], depth + 1);
      if (res) return res;
    }
    return null;
  }

  if (isSelfSigned(leaf)) {
    try { if (!leaf.verify(leaf.publicKey)) return { ok: false, error: 'chain-unverified' }; } catch { return { ok: false, error: 'chain-unverified' }; }
    const trusted = trustedFP.size === 0 ? true : trustedFP.has(leaf.fingerprint256);
    if (!trusted) return { ok: false, error: 'chain-unverified' };
    return { ok: true, path: [leaf], root: leaf };
  }

  const res = dfs(leaf, [], 0);
  if (res) return res;
  return { ok: false, error: 'chain-unverified' };
}

/**
 * verifyCertificate(certPem, options?) -> { valid: boolean, verdict: CertificateVerdict }
 */
function verifyCertificate(certPem, options = {}) {
  if (typeof certPem !== 'string' || certPem.trim() === '') {
    const err = new Error('certPem must be a non-empty PEM string');
    err.code = 'E_TYPE';
    throw err;
  }

  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    const err = new Error('options must be an object');
    err.code = 'E_TYPE';
    throw err;
  }

  const scanDate = parseScanDate(options.scanDate);

  let x509;
  try {
    x509 = new crypto.X509Certificate(certPem);
  } catch (e) {
    const err = new Error(`Failed to parse certificate: ${e.message}`);
    err.code = 'E_TYPE';
    throw err;
  }

  let registry;
  try {
    registry = loadRegistry();
  } catch (e) {
    const err = new Error(`Failed to load registry: ${e.message}`);
    err.code = 'E_TYPE';
    throw err;
  }
  const index = buildIndex(registry);

  const sigOid = x509.asymmetricKeyDetails?.oid || x509.sigAlgOID || x509.signatureAlgorithmOid || x509.signatureAlgorithm || 'unknown';

  const deadline = options.deadline ? toScanDate(options.deadline) : scanDate;
  const ctx = { index, scanDate, profile: 'cnsa2.0', deadline };
  const { verdict: baseVerdict } = verdictFor(x509, ctx);

  const verdict = {
    cert: {
      fingerprint: x509.fingerprint256,
      subject: x509.subject,
      issuer: x509.issuer,
      notBefore: x509.validFrom,
      notAfter: x509.validTo,
      sigAlgOid: sigOid,
    },
    status: baseVerdict.status,
    reason: baseVerdict.reason,
    evidence: baseVerdict.evidence,
    timestamp: scanDate,
  };

  const roots = collectCerts(options.roots, []);
  const bundles = collectCerts([], options.bundles);
  const allPool = [...roots, ...bundles];
  const trustedRoots = roots.length ? roots : allPool.filter(c => isSelfSigned(c));
  const pool = allPool.length ? allPool : [x509];
  const trustAnchors = trustedRoots.length ? trustedRoots : (isSelfSigned(x509) ? [x509] : []);

  const chain = buildChain(x509, pool, trustAnchors);
  let valid = false;

  if (chain.ok) {
    const root = chain.root;
    const chainExpired = chain.path.some(c => isExpired(c, scanDate));
    const chainNotYetValid = chain.path.some(c => isNotYetValid(c, scanDate));
    if (chainExpired) {
      valid = false;
      verdict.status = 'disallowed';
      verdict.reason = 'expired';
    } else if (chainNotYetValid) {
      valid = false;
      verdict.reason = 'chain-unverified';
    } else if (isSelfSigned(root) && chain.path.length === 1 && !hasCertSignUsage(root)) {
      valid = false;
      verdict.status = 'disallowed';
      verdict.reason = verdict.reason && verdict.reason !== 'meets-floor' ? verdict.reason : 'chain-unverified';
    } else {
      // chain signatures verified
      if (isExpired(x509, scanDate)) {
        valid = false;
        verdict.status = 'disallowed';
        verdict.reason = 'expired';
      } else {
        try {
          if (isSelfSigned(x509)) valid = x509.verify(x509.publicKey);
          else {
            const issuer = chain.path[1];
            valid = issuer ? x509.verify(issuer.publicKey) : false;
          }
        } catch { valid = false; }
        if (!valid) verdict.reason = 'chain-unverified';
      }
    }
  } else {
    valid = false;
    if (!(baseVerdict.status === 'disallowed' && baseVerdict.reason === 'expired')) {
      verdict.reason = 'chain-unverified';
    }
  }

  if (isExpired(x509, scanDate)) {
    valid = false;
    verdict.status = 'disallowed';
    verdict.reason = 'expired';
  }

  return { valid, verdict };
}

module.exports = { verifyCertificate };
