# Use Cases & Enterprise Integration

`@pqblocks/cnsa2-pki-auditor` provides automated post-quantum readiness inspection for enterprise PKI estates.

---

## 1. Federal & Defense Compliance Audits (CNSA 2.0)

Organizations subject to NSA CNSA 2.0 mandates (including US defense industrial base contractors) must ensure public key infrastructures transition to quantum-resistant algorithms:
- **Challenge:** Tracking thousands of TLS certificates, internal CAs, and code-signing roots manually is error-prone.
- **Solution:** Run `@pqblocks/cnsa2-pki-auditor` across server estates and repository secret stores. The auditor automatically classifies legacy RSA-2048/ECC certificates as `due` or `disallowed` based on deadline parameters, highlighting which certificates require replacement.

---

## 2. CI/CD Pipeline Gatekeeping

Integrate compliance scanning directly into continuous deployment workflows:
```yaml
- name: Audit X.509 Certificates
  run: |
    npx @pqblocks/cnsa2-pki-auditor scan ./certs \
      --deadline 2026-12-31 \
      --format sarif > cnsa2-audit.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cnsa2-audit.sarif
```

---

## 3. Cryptography Bill of Materials (CBOM) Generation

Enterprise supply chain compliance often demands structured inventory of cryptographic assets:
- **Solution:** Execute `--format cbom` to emit a CycloneDX 1.6 XML Cryptography Bill of Materials detailing certificate algorithms, key sizes, issuers, and validity windows.
