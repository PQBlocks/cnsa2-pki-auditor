# Testing Strategy & Test Execution

`@pqblocks/cnsa2-pki-auditor` maintains a comprehensive automated test suite with 100% passing status across 172 automated test cases.

---

## 1. Test Execution

Tests are executed using the native Node.js test runner (`node --test`).

```bash
# Run entire test suite
npm test

# Run individual test modules
node --test tests/package.test.js
node --test tests/reporting.test.js
node --test tests/S13-Enterprise-Adapters.test.js
node --test tests/S15-verifyCertificate-chain-building.test.js
node --test tests/S17-CLI-output-formats.test.js
```

---

## 2. Test Suite Architecture

| Test Suite File | Test Count | Focus Area |
| :--- | :---: | :--- |
| `tests/package.test.js` | 5 | Package exports, tree-shaking invariants, `npm pack` archive completeness |
| `tests/S1-Core-Engine-Facade.test.js` | 12 | Core audit facade, empty paths, oversized PEM inputs, profile validation |
| `tests/S2-CLI-Developer-Tools.test.js` | 8 | Command-line CLI exit codes, error reporting, format routing |
| `tests/S3-Serialization-Formats.test.js` | 9 | PEM/DER conversions, line wrapping, SHA-256 fingerprint preservation |
| `tests/S5-Profile-Registry.test.js` | 5 | OID registry loading, signature algorithm strength mappings |
| `tests/reporting.test.js` | 9 | SARIF 2.1.0 and CycloneDX 1.6 CBOM schema conformance via `xmllint` |
| `tests/S13-Enterprise-Adapters.test.js` | 10 | Adapter contract enforcement, format resolution, case-insensitivity |
| `tests/S15-verifyCertificate-chain-building.test.js` | 17 | X.509 certificate verification, root authority chains, expiration handling |
| `tests/S16-jwk-pem-roundtrip.test.js` | 5 | JWK and PEM key conversion roundtrips for EC and Ed25519 keys |
| `tests/S17-CLI-output-formats.test.js` | 5 | CLI output verification against golden text, JSON, SARIF, and CBOM fixtures |
| `tests/streaming-budget.test.js` | 4 | 10,000 certificate scale tests, 256 MiB RSS memory limit enforcement |
| `tests/walk.test.js` | 8 | Directory traversal, symlink handling, `maxFiles` cap verification |
| `tests/scan-date.test.js` | 12 | Deterministic date handling, leap year support, simulated system clocks |
| `tests/official-vectors.test.js` | 2 | Official NIST ACVP ML-DSA-sigVer-FIPS204 test vector verification |
| `tests/G3-negative-cases.test.js` | 4 | Corrupted input rejection, leading-zero OID prevention, symlink loops |
| `tests/kill-budget.test.js` | 2 | Per-certificate time budget execution (< 300 ms/cert) |
| `tests/progress.test.js` | 8 | Real-time progress callback lifecycle events (`walk` -> `done`) |
| `tests/exports.test.js` | 9 | Export signature verification across all public modules |
| `tests/golden.test.js` | 2 | Golden corpus classification accuracy |
| `tests/[S9] OpenSSL interop harness.test.js` | 3 | Cross-verification against native OpenSSL CLI execution |
| **Total Automated Tests** | **172** | **100% Pass, 0 Failures, 0 Skipped** |

---

## 3. Schema & Standards Validation

The test suite enforces external schema compliance without network dependencies using local vendored specifications:
- **OASIS SARIF 2.1.0:** Validated using `ajv-draft-04` against `tests/schemas/sarif-2.1.0.json`.
- **CycloneDX 1.6 CBOM:** Validated using `xmllint` against `tests/schemas/bom-1.6.xsd` and `tests/schemas/spdx.xsd`.
- **NIST ACVP Vectors:** Validated against 60 official ML-DSA-87 test vectors in `tests/official-vectors/`.
