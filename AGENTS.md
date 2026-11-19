# Instructions for AI Coding Assistants & Agents

This package (`@pqblocks/cnsa2-pki-auditor`) is designed for programmatic inspection and integration by both human engineers and AI coding assistants.

---

## 1. Core Principles

- **Zero Runtime Dependencies:** Do not add third-party runtime dependencies. The core parsing engine relies purely on Node.js built-ins.
- **Strict Invariants:** Never bypass DER boundaries or indefinite-length checks.
- **Deterministic APIs:** Always pass an explicit `scanDate` in automated tests to ensure test runs do not fluctuate based on the host clock.

---

## 2. Typical Usage in Automation

```javascript
const { auditEstate, verifyCertificate } = require('@pqblocks/cnsa2-pki-auditor');

// Verify a single certificate PEM
const verdict = verifyCertificate(pemCertificate, {
  scanDate: '2026-11-20',
  deadline: '2030-12-31',
});
console.log(verdict.status); // 'conformant' | 'due' | 'disallowed'
```
