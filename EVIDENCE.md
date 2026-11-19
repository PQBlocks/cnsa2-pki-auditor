# Evidence & Standards References

This package bases all cryptographic classification rules strictly on official, authoritative public standards:

---

## Authoritative Standards Citations

1. **NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)**
   - *Reference:* National Security Agency Cybersecurity Advisory, September 2022.
   - *Mandates:*
     - Software and firmware signing: ML-DSA-87 required (transitional deadline 2025; mandatory 2030).
     - Key establishment: ML-KEM-1024 required by 2033.
     - Legacy algorithms (RSA-2048, P-256) categorized as `due` for replacement prior to specified sunset dates.

2. **NIST FIPS 203 (ML-KEM)**
   - *Reference:* Module-Lattice-Based Key-Encapsulation Mechanism Standard, August 2024.
   - *OIDs Supported:*
     - `2.16.840.1.101.3.4.4.1` (ML-KEM-512)
     - `2.16.840.1.101.3.4.4.2` (ML-KEM-768)
     - `2.16.840.1.101.3.4.4.3` (ML-KEM-1024)

3. **NIST FIPS 204 (ML-DSA)**
   - *Reference:* Module-Lattice-Based Digital Signature Algorithm Standard, August 2024.
   - *OIDs Supported:*
     - `2.16.840.1.101.3.4.3.17` (ML-DSA-44)
     - `2.16.840.1.101.3.4.3.18` (ML-DSA-65)
     - `2.16.840.1.101.3.4.3.19` (ML-DSA-87)

4. **NIST FIPS 205 (SLH-DSA)**
   - *Reference:* Stateless Hash-Based Digital Signature Algorithm Standard, August 2024.

5. **OASIS SARIF 2.1.0**
   - *Reference:* OASIS Standard Static Analysis Results Interchange Format (SARIF) v2.1.0.

6. **CycloneDX 1.6**
   - *Reference:* CycloneDX Bill of Materials Specification version 1.6.
