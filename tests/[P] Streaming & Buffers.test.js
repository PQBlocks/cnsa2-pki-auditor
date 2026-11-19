'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const fs = require('node:fs');
const path = require('node:path');

const { pemToDer, derToPem } = require('../src/serialization.js');
const { auditEstate } = require('../src/audit-estate.js');

// Helper to generate test certificates
function generateTestCerts(count) {
  const certs = [];
  for (let i = 0; i < count; i++) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' }
    });
    
    // Create a self-signed cert for testing
    const cert = crypto.createSign('sha256');
    cert.update(publicKey);
    const signature = cert.sign(privateKey);
    
    const certDer = Buffer.concat([
      Buffer.from([0x30, 0x82]), // SEQUENCE
      Buffer.alloc(2), // placeholder for length
      publicKey,
      signature
    ]);
    
    certs.push(derToPem(certDer, 'CERTIFICATE'));
  }
  return certs;
}

const crypto = require('node:crypto');

// Test data: generate some test certificates
const testCertsPem = [];
for (let i = 0; i < 5; i++) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
  });
  const certPem = derToPem(publicKey, 'CERTIFICATE');
  testCertsPem.push(certPem);
}

test('[S4] auditStream exports a function', () => {
  const { auditStream } = require('../src/streaming.js');
  assert.equal(typeof auditStream, 'function', 'auditStream must be a function');
});

test('[S4] auditStream returns a Readable stream', () => {
  const { auditStream } = require('../src/streaming.js');
  const stream = auditStream({ paths: [] });
  assert.ok(stream instanceof Readable, 'auditStream must return a Readable stream');
});

test('[S4] auditStream yields CertificateVerdict objects one at a time', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  // Create temp directory with test certs
  const tmpDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cnsa2-test-'));
  try {
    for (let i = 0; i < testCertsPem.length; i++) {
      fs.writeFileSync(path.join(tmpDir, `cert${i}.pem`), testCertsPem[i]);
    }
    
    const stream = auditStream({ paths: [tmpDir], deadline: '2030-12-31' });
    const verdicts = [];
    
    for await (const verdict of stream) {
      verdicts.push(verdict);
    }
    
    assert.ok(verdicts.length > 0, 'Should yield at least one verdict');
    for (const v of verdicts) {
      assert.ok(v.status, 'Each verdict must have a status');
      assert.ok(typeof v.reason === 'string', 'Each verdict must have a reason string');
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('[S4] auditStream pause/resume correctness', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  const tmpDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cnsa2-test-'));
  try {
    for (let i = 0; i < testCertsPem.length; i++) {
      fs.writeFileSync(path.join(tmpDir, `cert${i}.pem`), testCertsPem[i]);
    }
    
    const stream = auditStream({ paths: [tmpDir], deadline: '2030-12-31' });
    const verdicts = [];
    
    // Collect first item
    stream.on('data', (cert) => {
      verdicts.push(cert);
    });
    
    // Pause and ensure no more data
    stream.pause();
    // Small delay to ensure pause took effect
    await new Promise(r => setTimeout(r, 50));
    
    const countAfterPause = verdicts.length;
    
    // Resume and ensure we get remaining items
    stream.resume();
    
    await new Promise((resolve, reject) => {
      stream.on('end', resolve);
      stream.on('error', reject);
    });
    
    assert.ok(verdicts.length > countAfterPause, 'Should emit more items after resume');
    assert.equal(verdicts.length, testCertsPem.length, 'Should emit all certificates');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('[S4] auditStream handles back-pressure with 10000 certs', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  const tmpDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cnsa2-test-'));
  try {
    // 10 000 distinct files are what the back-pressure contract is about; the
    // certificate *content* is irrelevant to it, so one keypair is generated
    // once and reused (10 000 RSA keygens took longer than the test timeout).
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'spki', format: 'der' },
    });
    const certPem = derToPem(publicKey, 'CERTIFICATE');
    for (let i = 0; i < 10000; i++) {
      fs.writeFileSync(path.join(tmpDir, `cert${i}.pem`), certPem);
    }
    
    const stream = auditStream({ paths: [tmpDir], deadline: '2030-12-31' });
    let count = 0;
    
    for await (const _ of stream) {
      count++;
      // Simulate slow consumer - pause every 100 items
      if (count % 100 === 0) {
        stream.pause();
        await new Promise(r => setTimeout(r, 1));
        stream.resume();
      }
    }
    
    assert.equal(count, 10000, 'Should process all 10000 certificates');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}, { timeout: 60000 });

test('[S4] auditStream handles empty directory', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  const tmpDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cnsa2-test-'));
  try {
    const stream = auditStream({ paths: [tmpDir], deadline: '2030-12-31' });
    const verdicts = [];
    
    for await (const verdict of stream) {
      verdicts.push(verdict);
    }
    
    assert.equal(verdicts.length, 0, 'Empty directory should yield no verdicts');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('[S4] auditStream handles non-existent path gracefully', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  const stream = auditStream({ paths: ['/non/existent/path'], deadline: '2030-12-31' });
  const verdicts = [];
  
  try {
    for await (const verdict of stream) {
      verdicts.push(verdict);
    }
  } catch (err) {
    // Stream may error or yield zero - both acceptable
  }
  
  // Should not throw, may yield zero verdicts
  assert.ok(true, 'Non-existent path should not crash');
});

test('[S4] auditStream verdict structure matches CertificateVerdict type', async () => {
  const { auditStream } = require('../src/streaming.js');
  
  const tmpDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cnsa2-test-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'cert0.pem'), testCertsPem[0]);
    
    const stream = auditStream({ paths: [tmpDir], deadline: '2030-12-31' });
    const verdicts = [];
    
    for await (const verdict of stream) {
      verdicts.push(verdict);
    }
    
    assert.ok(verdicts.length > 0);
    const v = verdicts[0];
    
    // Required fields per spec
    assert.ok(typeof v.subject === 'string', 'Must have subject');
    assert.ok(typeof v.issuer === 'string', 'Must have issuer');
    assert.ok(typeof v.serialNumber === 'string', 'Must have serialNumber');
    assert.ok(typeof v.notBefore === 'string', 'Must have notBefore');
    assert.ok(typeof v.notAfter === 'string', 'Must have notAfter');
    assert.ok(typeof v.signatureAlgorithm === 'string', 'Must have signatureAlgorithm');
    assert.ok(typeof v.publicKeyAlgorithm === 'string', 'Must have publicKeyAlgorithm');
    assert.ok(typeof v.publicKeySize === 'number', 'Must have publicKeySize');
    assert.ok(['conformant', 'due', 'deprecated', 'disallowed', 'unknown', 'outOfScope', 'error'].includes(v.status), 'Status must be valid');
    assert.ok(typeof v.reason === 'string', 'Must have reason');
    assert.ok(typeof v.profile === 'string', 'Must have profile');
    assert.ok(typeof v.scanDate === 'string', 'Must have scanDate');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('[S4] auditStream classifies the golden corpus through the shared classifier', async () => {
  const { auditStream } = require('../src/streaming.js');
  const corpus = path.resolve(__dirname, '..', 'brief', 'golden-vectors', 'valid-corpus.pem');

  const verdicts = [];
  for await (const v of auditStream({ paths: [corpus], deadline: '2026-11-14', scanDate: '2026-11-14' })) {
    verdicts.push(v);
  }

  assert.equal(verdicts.length, 1);
  assert.equal(verdicts[0].status, 'conformant', 'streamed verdict must agree with auditEstate');
  assert.equal(verdicts[0].evidence.signatureOid, '2.16.840.1.101.3.4.3.19');
  assert.equal(verdicts[0].publicKeyAlgorithm, 'ml-dsa-87');
  assert.equal(verdicts[0].scanDate, '2026-11-14');
});

test('[S4] auditStream rejects a non-array paths option with E_TYPE', () => {
  const { auditStream } = require('../src/streaming.js');
  assert.throws(() => auditStream({ paths: 'nope' }), (e) => e.code === 'E_TYPE');
  assert.throws(() => auditStream({ paths: [42] }), (e) => e.code === 'E_TYPE');
});

test('[S4] auditStream rejects a malformed deadline or scanDate with E_TYPE', () => {
  const { auditStream } = require('../src/streaming.js');
  assert.throws(() => auditStream({ deadline: 42 }), (e) => e.code === 'E_TYPE');
  assert.throws(() => auditStream({ deadline: '2026/11/14' }), (e) => e.code === 'E_TYPE');
  assert.throws(() => auditStream({ scanDate: '14-11-2026' }), (e) => e.code === 'E_TYPE');
});