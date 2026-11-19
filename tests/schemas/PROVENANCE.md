# Vendored schemas — provenance (spec §5 S9; R1)

Retrieved 2026-11-15 via curl from the upstream CycloneDX/OASIS sources named
below. No file was modified after download; hashes are of the downloaded bytes.

| File | Source URL | sha256 | License / terms |
|---|---|---|---|
| sarif-2.1.0.json | https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/sarif-2.1/schema/sarif-schema-2.1.0.json (OASIS SARIF 2.1.0 JSON Schema, draft-04, id `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`) | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` | OASIS; distributed for interoperability validation |
| bom-1.6.xsd | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.xsd (CycloneDX BOM Schema v1.6) | `e2e09271aea918657f08b11c3d682413fddc8b1ee3944b9a902bf6d339a5b130` | Apache-2.0 (see license header in the XSD) |
| spdx.xsd | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/spdx.xsd (referenced by `bom-1.6.xsd` via `<xs:import namespace="http://cyclonedx.org/schema/spdx" schemaLocation="http://cyclonedx.org/schema/spdx"/>`) | `cce0672755fac029279801a0244112345e493ec6e6e1b91f496c286753c11ef4` | Apache-2.0 (same repository) |
| catalog.xml | authored in this lane (rewriteURI `http://cyclonedx.org/schema/spdx` -> `./spdx.xsd`) | n/a (lane file) | n/a |

Validation commands used by the tests
- SARIF: JSON-Schema draft-04 validation via ajv (+ ajv-draft-04), required
  only at test time; declared under devDependencies.
- CBOM: `xmllint --noout --catalogs tests/schemas/catalog.xml --schema tests/schemas/bom-1.6.xsd <file>.cbom`
  (catalog redirects the SPDX import to the vendored spdx.xsd; no network needed).

If the bytes above are ever re-fetched, hashes must match before the schemas
are used by any gate.
