# Changelog

All notable changes to `@pqblocks/cnsa2-pki-auditor` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-20

### Added
- Initial public release of `@pqblocks/cnsa2-pki-auditor`.
- Core compliance engine for X.509 certificate estates against NSA CNSA 2.0 and NIST FIPS 203/204/205 requirements.
- Public JavaScript and TypeScript APIs: `auditEstate`, `auditStream`, `verifyCertificate`, `loadRegistry`, `buildReport`, `generateSARIF`, `generateCBOM`, `parsePEM`, `parseDER`.
- Enterprise compliance export adapters emitting OASIS SARIF 2.1.0 and CycloneDX 1.6 Cryptography Bill of Materials (CBOM).
- Command-line interface `cnsa2-pki-audit` with customizable scan dates, deadlines, and output formats (text, JSON, SARIF, CBOM).
- Low-memory streaming auditor (`auditStream`) capable of processing 10,000+ certificates under 256 MiB RSS.
- NIST ACVP ML-DSA-87 test vector verification suite.
