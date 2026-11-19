# Security Notes & Threat Model

This document outlines the security architecture, threat model, and defensive invariants of `@pqblocks/cnsa2-pki-auditor`.

---

## 1. Threat Model & Security Posture

`@pqblocks/cnsa2-pki-auditor` is an enterprise compliance inspection tool designed to run in CI/CD pipelines, container build steps, and administrative audit environments. It parses untrusted X.509 certificate files, bundles, and directory trees, categorizing cryptographic algorithms against NSA CNSA 2.0 and NIST FIPS standards.

### Threat Assumptions & Boundaries

| Threat Vector | Severity | Mitigation Invariant |
| :--- | :---: | :--- |
| **Malformed ASN.1 / DER payloads** | High | Strict bounds checking; indefinite-length encoding is strictly rejected (`E_TYPE`); zero buffer over-reads. |
| **Oversized PEM input / Zip Bombs** | High | Default file size cap of 1 MiB (`E_SIZE`); file traversal bounded by `maxFiles` (default: 100,000 files). |
| **Symlink Loops & Path Traversal** | Medium | Canonical path resolution with recursive cycle detection; symlink loops are gracefully skipped without process crash. |
| **Memory Exhaustion (DoS)** | High | Streaming engine (`auditStream`) with bounded internal queue and back-pressure; guarantees execution within 256 MiB RSS for estates > 10,000 certificates. |
| **Secret / Credential Leakage** | Critical | PKCS#12 passwords and private keys are never persisted, echoed to logs, or serialized into SARIF / CBOM reports. |
| **Clock Tampering / Flaky Expiry** | Medium | Deterministic date injection via `scanDate`; all expiration and deprecation checks execute against explicit reference dates. |

---

## 2. ASN.1 & DER Parsing Guarantees

The auditor employs a hardened, minimal DER reader (`src/der.js`) specifically constrained for X.509 certificate structural inspection:

1. **Definite Length Only:**
   - Any DER tag with indefinite length (`0x80`) is immediately rejected with `E_TYPE`.
   - Length encodings requiring more than 4 octets are disallowed to prevent integer overflow.
2. **Object Identifier (OID) Normalization:**
   - OIDs with leading zeros in sub-identifiers (non-canonical encoding) are rejected with `E_TYPE`.
   - All OID lookups are executed against a frozen, immutable built-in registry (`src/registry.json`).
3. **Signature Algorithm Validation:**
   - Signature algorithm identifiers must match the internal algorithm dictionary. Unknown or unparsed algorithms trigger an explicit warning and a status of `unknown` rather than failing closed or silently accepting.

---

## 3. Resource & Execution Limits

To ensure robust deployment across serverless and restricted CI environments:

- **Max Estate Files:** Default limit is 100,000 files. Traversals exceeding this cap immediately abort with exit code 2.
- **Max File Size:** Files exceeding 1 MiB are skipped with an `E_SIZE` finding to protect the event loop.
- **Timeouts:** Optional `timeoutMs` enforcement per batch to prevent long-running hanging I/O.

---

## 4. Reporting Invariants (SARIF & CBOM)

1. **Vulnerability Claims:**
   - The auditor assesses **cryptographic policy compliance**, not dynamic exploitability.
   - Every inspected certificate in SARIF carries `vuln-status = none` to prevent false positive security alert storms in centralized SIEM/SOAR platforms.
2. **Deterministic Output:**
   - Given identical inputs and `scanDate`, SARIF and CBOM outputs are byte-for-byte deterministic.
   - Document UUIDs are derived deterministically using RFC 4122 v5 UUID hashing of report content.
