# @pqblocks/cnsa2-pki-auditor

[![CI](https://github.com/PQBlocks/cnsa2-pki-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/PQBlocks/cnsa2-pki-auditor/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D25-brightgreen.svg)](package.json)
[![Status](https://img.shields.io/badge/status-Stable-059669.svg)](package.json)
[![npm version](https://img.shields.io/npm/v/@pqblocks/cnsa2-pki-auditor.svg)](https://www.npmjs.com/package/@pqblocks/cnsa2-pki-auditor)
[![Docs](https://img.shields.io/badge/docs-pqblocks.github.io-059669.svg)](https://pqblocks.github.io/packages/cnsa2-pki-auditor/)

> High-assurance X.509 certificate estate compliance auditor enforcing NSA CNSA 2.0 and NIST FIPS 203/204/205 post-quantum standards with SARIF and CycloneDX 1.6 CBOM export.

---

## Overview

As enterprise public key infrastructures transition to post-quantum cryptography, security engineers must audit thousands of TLS certificates, internal CAs, and code-signing credentials against strict federal migration schedules (e.g. NSA CNSA 2.0, NIST IR 8547, and OMB M-26-15).

`@pqblocks/cnsa2-pki-auditor` replaces brittle shell scripts and manual OpenSSL loops with a high-throughput, zero-dependency Node.js auditing engine. It walks certificate trees, parses ASN.1/DER structures in constant memory, validates algorithm OIDs, checks root-to-leaf signature chains, and outputs machine-readable compliance artifacts (OASIS SARIF 2.1.0 and CycloneDX 1.6 CBOM).

---

## Key Features

- **Standard Compliance**: Enforces NSA CNSA 2.0 transition rules, NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), and NIST FIPS 205 (SLH-DSA).
- **Zero Runtime Dependencies**: Pure JavaScript implementation using Node.js built-in primitives (`node:crypto`, `node:fs`, `node:stream`).
- **Bounded Resource Scaling**: Includes a streaming engine (`auditStream`) capable of processing 10,000+ certificates in under 256 MiB RSS.
- **Enterprise Reporting**: Emits native SARIF 2.1.0 for GitHub Code Scanning and CycloneDX 1.6 XML CBOMs for SBOM pipelines.
- **Deterministic**: Invariant date injection (`scanDate`) guarantees byte-for-byte reproducible compliance reports.
- **CLI & Library**: Accessible both as a CLI tool (`cnsa2-pki-audit`) and programmatic CommonJS/ESM library.

---

## Installation

```bash
# Install as a project dependency
npm install @pqblocks/cnsa2-pki-auditor

# Or install globally for CLI use
npm install -g @pqblocks/cnsa2-pki-auditor
```

Package & documentation: [npm (`@pqblocks/cnsa2-pki-auditor`)](https://www.npmjs.com/package/@pqblocks/cnsa2-pki-auditor) · [PQBlocks Docs](https://pqblocks.github.io/packages/cnsa2-pki-auditor/)

---

## CLI Usage

The package exposes the `cnsa2-pki-audit` executable:

```bash
# Basic estate scan with human-readable output
cnsa2-pki-audit scan /etc/ssl/certs --deadline 2030-12-31

# Generate machine-readable JSON report
cnsa2-pki-audit scan ./certs --deadline 2030-12-31 --format json

# Export OASIS SARIF for CI/CD code scanning
cnsa2-pki-audit scan ./certs --deadline 2030-12-31 --format sarif > audit.sarif

# Export CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
cnsa2-pki-audit scan ./certs --deadline 2030-12-31 --format cbom > cbom.xml
```

### CLI Arguments & Options

| Option | Description | Default |
| :--- | :--- | :--- |
| `scan <path>` | Root path or file to scan (PEM or DER certificate bundles) | *Required* |
| `--deadline <YYYY-MM-DD>` | Compliance enforcement deadline for transition | *Required* |
| `--profile <name>` | Compliance profile (`cnsa2.0`, `fips-140-2`) | `cnsa2.0` |
| `--format <type>` | Output format: `text`, `json`, `sarif`, `cbom` | `text` |
| `--scan-date <YYYY-MM-DD>` | Effective evaluation date for certificate validity | Today (UTC) |
| `--max-files <number>` | Safety limit on total certificates inspected | `100000` |

---

## Programmatic API

### Quickstart

```javascript
import { auditEstate, verifyCertificate } from '@pqblocks/cnsa2-pki-auditor';

// Audit certificate directory or PEM files against CNSA 2.0
const result = await auditEstate({
  paths: [],
  deadline: '2030-12-31',
  scanDate: '2026-11-20',
});

console.log('Audited certificates:', result.summary.total);
console.log('Errors:', result.summary.errors);
```

---

## Architecture

```mermaid
flowchart TD
    IN["Certificate Paths / PEM or DER Bundles"] --> WALK["audit-estate.js (makeWalker, maxFiles) & streaming.js (auditStream)"]
    WALK --> SER["serialization.js (parsePEM / pemToDer) & der.js (TLV Walker)"]
    SER --> VER["audit-estate.js (verdictFor) & verify.js (verifyCertificate, buildChain)"]
    REG["registry.json (loadRegistry, CNSA2_CATEGORY_FLOOR = 5)"] --> VER
    VER --> REP["reporting.js (buildReport)"]
    REP --> SARIF["reporting.js (generateSARIF - OASIS SARIF 2.1.0)"]
    REP --> CBOM["reporting.js (generateCBOM - CycloneDX 1.6 XML)"]
```

```mermaid
sequenceDiagram
    participant Caller as "CLI / API Caller"
    participant Engine as "audit-estate.js / streaming.js"
    participant Parser as "serialization.js & der.js"
    participant Registry as "registry.json (loadRegistry)"
    participant Verifier as "verify.js (verifyCertificate)"
    participant Reporter as "reporting.js"

    Caller->>Engine: auditEstate({ paths, deadline, scanDate, profile })
    Engine->>Registry: loadRegistry(customPath)
    Registry-->>Engine: OID category & disallowDate table
    loop Each certificate up to maxFiles
        Engine->>Parser: parsePEM / parseDER
        Parser-->>Engine: DER bytes & SPKI OID
        Engine->>Verifier: evaluate signature OID, expiry, and chain
        Verifier-->>Engine: CertificateVerdict (conformant / due / deprecated / disallowed / unknown)
    end
    Engine->>Reporter: buildReport(verdicts)
    Reporter-->>Caller: AuditEstateResult
    opt Enterprise export
        Caller->>Reporter: generateSARIF(report) or generateCBOM(report)
        Reporter-->>Caller: SARIF 2.1.0 JSON or CycloneDX 1.6 XML
    end
```

---

## API Reference

The library exports exactly 9 focused functions:

| Function | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| `auditEstate` | `(options: AuditOptions)` | `Promise<AuditEstateResult>` | Recursively audits certificate paths and returns a summary report. |
| `auditStream` | `(options: AuditOptions)` | `ReadableStream` | Streams certificate verdicts sequentially with back-pressure. |
| `verifyCertificate` | `(pemOrDer: string \| Buffer, options?: VerifyOptions)` | `CertificateVerdict` | Evaluates a single certificate against CNSA 2.0 parameters. |
| `loadRegistry` | `(customPath?: string)` | `Object` | Loads and caches the immutable OID algorithm registry. |
| `buildReport` | `(verdicts: CertificateVerdict[])` | `AuditReport` | Aggregates individual verdicts into an audit summary report. |
| `generateSARIF` | `(report: AuditReport)` | `string` | Serializes an audit report into OASIS SARIF 2.1.0 JSON. |
| `generateCBOM` | `(report: AuditReport)` | `string` | Serializes an audit report into CycloneDX 1.6 XML CBOM. |
| `parsePEM` | `(pemText: string)` | `Buffer[]` | Extracts raw binary DER blocks from PEM-encoded certificates. |
| `parseDER` | `(derBuffer: Buffer)` | `ParsedCertificate` | Parses structural ASN.1 fields without native dependencies. |

---

## Benchmarks

Single-threaded benchmark against native OpenSSL command loops:

| Certificate Estate Size | Auditor Latency | OpenSSL Loop Latency | Speedup | Peak RSS Memory |
| :---: | :---: | :---: | :---: | :---: |
| **50 certs** | 122.67 ms | 1,031.88 ms | **8.41x** | 58.99 MiB |
| **100 certs** | 123.05 ms | 2,157.45 ms | **17.53x** | 59.06 MiB |
| **200 certs** | 160.62 ms | 3,852.40 ms | **23.98x** | 66.40 MiB |
| **400 certs** | 200.16 ms | 7,795.84 ms | **38.95x** | 68.63 MiB |

*Full metrics and methodology documented in [BENCHMARKS.md](BENCHMARKS.md).*

---

## Security & Vulnerability Reporting

Please report security issues **privately** through GitHub Private Vulnerability Reporting:
[Report a Vulnerability](https://github.com/PQBlocks/cnsa2-pki-auditor/security/advisories/new)

Alternatively, file an issue or contact the maintainer directly:
- **Author:** Govind Dubey (`govinddubeycse+pqblocks@gmail.com`)

*For threat models and defensive invariants, see [SECURITY_NOTES.md](SECURITY_NOTES.md).*

---

## License

Released under the [Apache License 2.0](LICENSE).
Copyright 2026 The PQBlocks Authors.
