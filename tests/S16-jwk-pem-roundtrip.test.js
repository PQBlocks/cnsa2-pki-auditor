'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { pemToJwk, jwkToPem } = require(path.resolve(process.cwd(), 'src', 'serialization.js'));

function fixture(name) {
  return fs.readFileSync(path.resolve(process.cwd(), 'tests', 'fixtures', name), 'utf8');
}

function spkiFingerprint(pem) {
  const der = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex');
}

test('[S16] pemToJwk/jwkToPem round-trip preserves SHA-256 fingerprint for EC P-256/384/521', () => {
  for (const file of ['ec-p256-public.pem', 'ec-p384-public.pem', 'ec-p521-public.pem']) {
    const pem = fixture(file);
    const jwk = pemToJwk(pem);
    assert.equal(jwk.kty, 'EC', `expected EC kty for ${file}`);
    const roundTripPem = jwkToPem(jwk);
    assert.equal(spkiFingerprint(roundTripPem), spkiFingerprint(pem), `fingerprint mismatch for ${file}`);
  }
});

test('[S16] pemToJwk/jwkToPem round-trip preserves SHA-256 fingerprint for Ed25519', () => {
  const pem = fixture('ed25519-public.pem');
  const jwk = pemToJwk(pem);
  assert.equal(jwk.kty, 'OKP', 'Ed25519 must export as OKP JWK');
  assert.equal(jwk.crv, 'Ed25519');
  const roundTripPem = jwkToPem(jwk);
  assert.equal(spkiFingerprint(roundTripPem), spkiFingerprint(pem));
});

test('[S16] jwkToPem rejects RSA-family JWK with E_TYPE', () => {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaJwk = publicKey.export({ format: 'jwk' });
  assert.equal(rsaJwk.kty, 'RSA');
  assert.throws(() => jwkToPem(rsaJwk), (err) => err && err.code === 'E_TYPE');
});

test('[S16] pemToJwk rejects non-EC/Ed25519 keys with E_TYPE', () => {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPem = publicKey.export({ type: 'spki', format: 'pem' });
  assert.throws(() => pemToJwk(rsaPem), (err) => err && err.code === 'E_TYPE');
});

test('[S16] pemToJwk/jwkToPem validate input types', () => {
  assert.throws(() => pemToJwk(123), (err) => err && err.code === 'E_TYPE');
  assert.throws(() => pemToJwk('not a key'), (err) => err && err.code === 'E_TYPE');
  assert.throws(() => jwkToPem(null), TypeError);
});
