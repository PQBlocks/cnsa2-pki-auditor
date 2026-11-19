'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { pemToDer, derToPem, jwkToPem } = require('../src/serialization.js');

test('[S3] pemToDer converts valid PEM to DER buffer', () => {
  const dummyDer = Buffer.from('HelloWorldInDerFormat1234567890abcdef');
  const pem = derToPem(dummyDer, 'CERTIFICATE');
  const extractedDer = pemToDer(pem);

  assert.ok(Buffer.isBuffer(extractedDer), 'Output must be a Buffer');
  assert.deepEqual(extractedDer, dummyDer, 'Extracted DER must match original');
});

test('[S3] pemToDer handles valid-corpus.pem from golden vectors', () => {
  const goldenPath = path.resolve(__dirname, '..', 'brief', 'golden-vectors', 'valid-corpus.pem');
  if (fs.existsSync(goldenPath)) {
    const pem = fs.readFileSync(goldenPath, 'utf8');
    const der = pemToDer(pem);
    assert.ok(der.length > 0, 'DER output must not be empty');

    // Calculate sha256
    const fp1 = crypto.createHash('sha256').update(der).digest('hex');
    assert.equal(typeof fp1, 'string');
    assert.equal(fp1.length, 64);
  }
});

test('[S3] pemToDer error conditions', () => {
  assert.throws(() => pemToDer(123), TypeError, 'Non-string input throws TypeError');
  assert.throws(() => pemToDer(null), TypeError, 'Null input throws TypeError');
  assert.throws(() => pemToDer('Not a PEM string'), Error, 'Missing delimiters throws Error');
  assert.throws(() => pemToDer('-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----'), Error, 'Empty PEM content throws Error');
});

test('[S3] derToPem wraps lines at 64 characters with custom labels', () => {
  const data = Buffer.alloc(100, 0x42);
  const pem = derToPem(data, 'PUBLIC KEY');

  assert.ok(pem.startsWith('-----BEGIN PUBLIC KEY-----\n'));
  assert.ok(pem.endsWith('-----END PUBLIC KEY-----\n'));

  const lines = pem.trim().split('\n');
  // First and last lines are headers
  const contentLines = lines.slice(1, -1);
  for (let i = 0; i < contentLines.length - 1; i++) {
    assert.equal(contentLines[i].length, 64, `Line ${i} must have length 64`);
  }
  assert.ok(contentLines[contentLines.length - 1].length <= 64, 'Last line must be <= 64');
});

test('[S3] derToPem input validation', () => {
  assert.throws(() => derToPem('string-not-buffer'), TypeError);
  assert.throws(() => derToPem(null), TypeError);
  assert.throws(() => derToPem({}), TypeError);
});

test('[S3] round-trip PEM -> DER -> PEM preserves SHA-256 fingerprint', () => {
  // Generate random bytes for DER
  const originalDer = crypto.randomBytes(256);
  const pem1 = derToPem(originalDer, 'CERTIFICATE');
  const der1 = pemToDer(pem1);
  const pem2 = derToPem(der1, 'CERTIFICATE');
  const der2 = pemToDer(pem2);

  assert.deepEqual(der1, der2, 'DER representations must be identical');

  const fp1 = crypto.createHash('sha256').update(der1).digest('hex');
  const fp2 = crypto.createHash('sha256').update(der2).digest('hex');
  assert.equal(fp1, fp2, 'SHA-256 fingerprints must match across round-trip');
});

test('[S3] round-trip with real X.509 cert from golden vectors preserves SHA-256 fingerprint', () => {
  const goldenPath = path.resolve(__dirname, '..', 'brief', 'golden-vectors', 'valid-corpus.pem');
  if (fs.existsSync(goldenPath)) {
    const originalPem = fs.readFileSync(goldenPath, 'utf8');
    const der1 = pemToDer(originalPem);
    const roundTripPem = derToPem(der1, 'CERTIFICATE');
    const der2 = pemToDer(roundTripPem);

    const fp1 = crypto.createHash('sha256').update(der1).digest('hex');
    const fp2 = crypto.createHash('sha256').update(der2).digest('hex');
    assert.equal(fp1, fp2, 'Golden cert SHA-256 fingerprint preserved');
  }
});

test('[S3] jwkToPem converts EC keys (P-256, P-384, P-521) to PEM', () => {
  const curves = ['P-256', 'P-384', 'P-521'];

  for (const crv of curves) {
    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: crv });
    const jwk = publicKey.export({ format: 'jwk' });

    assert.equal(jwk.kty, 'EC');
    assert.equal(jwk.crv, crv);

    const pem = jwkToPem(jwk);
    assert.ok(typeof pem === 'string', 'PEM should be a string');
    assert.ok(pem.includes('-----BEGIN PUBLIC KEY-----'), 'Contains SPKI header');
    assert.ok(pem.includes('-----END PUBLIC KEY-----'), 'Contains SPKI footer');

    // Verify the resulting PEM parses back into a key object
    const importedKey = crypto.createPublicKey(pem);
    assert.equal(importedKey.asymmetricKeyType, 'ec');
  }
});

test('[S3] jwkToPem input validation', () => {
  assert.throws(() => jwkToPem(null), TypeError);
  assert.throws(() => jwkToPem('not an object'), TypeError);
  assert.throws(() => jwkToPem({ kty: 'INVALID_TYPE' }), Error);
});
