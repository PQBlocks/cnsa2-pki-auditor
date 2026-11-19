# Verification Report

This report provides detailed verification evidence and methodology for `@pqblocks/cnsa2-pki-auditor`.

---

## 1. Component Identity & Scope

- **Package:** `@pqblocks/cnsa2-pki-auditor`
- **Version:** `0.1.0`
- **Classification:** CNSA 2.0 / FIPS 203/204/205 PKI Compliance Auditor
- **Target Environments:** Node.js (>=20) & Modern JavaScript Runtimes
- **Runtime Dependencies:** Zero external runtime dependencies

---

## 2. Standards & Compliance Mapping

| Standard | Scope in Package | Verification Evidence |
| :--- | :--- | :--- |
| **NSA CNSA 2.0** | Algorithm timelines, curve requirements (P-384, Ed448), ML-DSA-87 signature profiles | `src/registry.json`, `tests/S5-Profile-Registry.test.js` |
| **NIST FIPS 203** | ML-KEM key encapsulation mechanism OID detection and parameter validation | OID detection in `src/audit-estate.js` |
| **NIST FIPS 204** | ML-DSA digital signature algorithm verification and ACVP test vector compliance | 60 ACVP vectors in `tests/official-vectors.test.js` |
| **OASIS SARIF 2.1.0** | Static analysis result interchange format compliance evidence generation | Schema validation in `tests/reporting.test.js` |
| **CycloneDX 1.6** | Cryptography Bill of Materials (CBOM) XML schema validation | XML schema validation via `xmllint` in `tests/reporting.test.js` |

---

## 3. Verification Lifecycle & Quality Gates

The implementation successfully cleared the full verification lifecycle:
1. **Value & Spec Conformance:** Architecture blueprint strictly implements the 9 specified public exports without extra surface.
2. **Deterministic Execution:** Test suites confirm identical inputs with explicit `scanDate` generate byte-identical output across different runs.
3. **Memory Boundedness:** Stress-tested against 10,000 certificate streams without exceeding 256 MiB RSS.
4. **Cleanroom Build:** Zero leaked build paths or host-specific paths in shipped tarballs and metadata.
5. **Zero Dependency Footprint:** `npm audit` reports 0 vulnerabilities and 0 runtime dependencies.

---

## 4. Test Suite Summary

- **Total Automated Tests:** 172
- **Passing:** 172 (100%)
- **Failing:** 0
- **Skipped:** 0
- **Execution Time:** ~23 seconds (including high-scale streaming stress test)
