'use strict';

const crypto = require('node:crypto');

/**
 * Extracts DER bytes from a PEM-encoded string.
 *
 * @param {string} pem - PEM encoded string
 * @returns {Buffer} DER bytes
 */
function pemToDer(pem) {
  if (typeof pem !== 'string') {
    throw new TypeError('Expected PEM input to be a string');
  }

  // Find BEGIN and END lines
  const beginMatch = pem.match(/-----BEGIN [^-]+-----/);
  const endMatch = pem.match(/-----END [^-]+-----/);

  if (!beginMatch || !endMatch) {
    throw new Error('Invalid PEM: missing BEGIN/END delimiters');
  }

  const beginIdx = pem.indexOf(beginMatch[0]) + beginMatch[0].length;
  const endIdx = pem.indexOf(endMatch[0]);

  if (beginIdx >= endIdx) {
    throw new Error('Invalid PEM: corrupted delimiters');
  }

  const base64Content = pem
    .slice(beginIdx, endIdx)
    .replace(/[\r\n\s]/g, '');

  if (base64Content.length === 0) {
    throw new Error('Invalid PEM: empty content');
  }

  return Buffer.from(base64Content, 'base64');
}

/**
 * Wraps DER bytes into a PEM-encoded string with 64-character line breaks.
 *
 * @param {Buffer|Uint8Array} der - Binary DER buffer
 * @param {string} [label='CERTIFICATE'] - PEM header label
 * @returns {string} PEM formatted string
 */
function derToPem(der, label = 'CERTIFICATE') {
  if (!Buffer.isBuffer(der) && !(der instanceof Uint8Array)) {
    throw new TypeError('Expected DER input to be a Buffer or Uint8Array');
  }

  const buf = Buffer.isBuffer(der) ? der : Buffer.from(der);
  const base64 = buf.toString('base64');
  const lines = [];

  for (let i = 0; i < base64.length; i += 64) {
    lines.push(base64.slice(i, i + 64));
  }

  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Converts a JSON Web Key (JWK) object to a PEM-formatted public key.
 * Supports EC keys (P-256, P-384, P-521) and Ed25519 keys.
 * RSA-family JWKs are rejected with E_TYPE.
 *
 * @param {Object} jwk - JWK object
 * @returns {string} PEM formatted public key
 */
function jwkToPem(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new TypeError('Expected JWK input to be an object');
  }

  if (jwk.kty === 'RSA' || jwk.kty === 'RSA-PSS' || jwk.kty === 'RSASSA-PSS') {
    throw makeTypeError('RSA-family JWK is not supported');
  }

  const supportedEcCurves = new Set(['P-256', 'P-384', 'P-521']);
  if (jwk.kty === 'EC') {
    if (!supportedEcCurves.has(jwk.crv)) {
      throw makeTypeError(`Unsupported EC curve: ${String(jwk.crv)}`);
    }
  } else if (jwk.kty === 'OKP') {
    if (jwk.crv !== 'Ed25519') {
      throw makeTypeError(`Unsupported OKP curve: ${String(jwk.crv)}`);
    }
  } else {
    throw makeTypeError(`Unsupported JWK key type: ${String(jwk.kty)}`);
  }

  let keyObject;
  try {
    keyObject = crypto.createPublicKey({
      key: jwk,
      format: 'jwk',
    });
  } catch (err) {
    throw makeTypeError(`Invalid JWK: ${err.message}`);
  }

  return keyObject.export({
    type: 'spki',
    format: 'pem',
  });
}

/**
 * Converts a PEM-formatted public key to a JSON Web Key (JWK).
 * Supports EC keys (P-256, P-384, P-521) and Ed25519 keys.
 * Non-EC/Ed25519 keys are rejected with E_TYPE.
 *
 * @param {string} pem - PEM encoded public key
 * @returns {Object} JWK object
 */
function pemToJwk(pem) {
  if (typeof pem !== 'string') {
    throw makeTypeError('Expected PEM input to be a string');
  }

  let keyObject;
  try {
    keyObject = crypto.createPublicKey(pem);
  } catch (err) {
    throw makeTypeError(`Invalid PEM public key: ${err.message}`);
  }

  const type = keyObject.asymmetricKeyType;
  if (type === 'ec') {
    const jwk = keyObject.export({ format: 'jwk' });
    const supportedEcCurves = new Set(['P-256', 'P-384', 'P-521']);
    if (!supportedEcCurves.has(jwk.crv)) {
      throw makeTypeError(`Unsupported EC curve: ${String(jwk.crv)}`);
    }
    return jwk;
  }

  if (type === 'ed25519') {
    return keyObject.export({ format: 'jwk' });
  }

  throw makeTypeError(`Unsupported key type for JWK conversion: ${String(type)}`);
}

const { findSpkiAlgorithmOid } = require('./der.js');

function buildParsedCert(cert, derBuffer, pemString) {
  const subject = String(cert.subject || '');
  const issuer = String(cert.issuer || '');
  let isSelfSigned = subject === issuer;
  try {
    isSelfSigned = isSelfSigned && cert.verify(cert.publicKey);
  } catch (_) {
    isSelfSigned = false;
  }
  let keyAlgOid;
  try {
    keyAlgOid = findSpkiAlgorithmOid(Buffer.from(derBuffer));
  } catch (err) {
    throw makeTypeError(`unsupported certificate structure (SPKI OID): ${err.message}`);
  }
  return {
    pem: pemString,
    der: new Uint8Array(derBuffer),
    subject,
    issuer,
    notBefore: cert.validFromDate ? cert.validFromDate.toISOString() : '',
    notAfter: cert.validToDate ? cert.validToDate.toISOString() : '',
    sigAlgOid: String(cert.signatureAlgorithmOid || ''),
    keyAlgOid,
    isSelfSigned,
  };
}

/**
 * Parses a PEM certificate block into a ParsedCert (spec §1 ParsedCert).
 * Throws Error with .code === 'E_TYPE' on invalid input.
 */
function parsePEM(pem) {
  if (typeof pem !== 'string' || pem.trim() === '') {
    throw makeTypeError('parsePEM expects a non-empty PEM string');
  }
  let der;
  try {
    der = pemToDer(pem);
  } catch (err) {
    throw makeTypeError(`invalid PEM: ${err.message}`);
  }
  let cert;
  try {
    cert = new crypto.X509Certificate(der);
  } catch (err) {
    throw makeTypeError(`invalid X.509 certificate: ${err.message}`);
  }
  return buildParsedCert(cert, der, pem);
}

/**
 * Parses a DER-encoded certificate into a ParsedCert (spec §1 ParsedCert).
 * Throws Error with .code === 'E_TYPE' on invalid input.
 */
function parseDER(der) {
  if (typeof der === 'string') {
    // Base64-encoded DER (spec §1 type signature parseDER(der: string)).
    der = Buffer.from(der, 'base64');
    if (der.length === 0) {
      throw makeTypeError('parseDER expects non-empty DER (or base64 of DER), got an empty decode');
    }
  }
  if (!Buffer.isBuffer(der) && !(der instanceof Uint8Array)) {
    throw makeTypeError('parseDER expects a Buffer, Uint8Array, or base64 string');
  }
  if (der.length === 0) {
    throw makeTypeError('parseDER expects a non-empty DER buffer');
  }
  const buf = Buffer.isBuffer(der) ? der : Buffer.from(der);
  let cert;
  try {
    cert = new crypto.X509Certificate(buf);
  } catch (err) {
    throw makeTypeError(`invalid DER certificate: ${err.message}`);
  }
  return buildParsedCert(cert, buf, derToPem(buf));
}

function makeTypeError(message) {
  const err = new Error(message);
  err.code = 'E_TYPE';
  return err;
}

module.exports = {
  pemToDer,
  derToPem,
  jwkToPem,
  pemToJwk,
  parsePEM,
  parseDER,
};
