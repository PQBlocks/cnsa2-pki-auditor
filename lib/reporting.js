'use strict';

// S9 — SARIF 2.1 + CycloneDX 1.6 CBOM emission (spec §4/§6, S9 slice row).
//
// Pure generators: report object in (the object returned by `auditEstate`),
// document string out. Every inspected certificate carries
// `vuln-status = none` — this tool reports parameter-level conformance and
// makes no claim of exploitability either way.

const crypto = require('node:crypto');

const TOOL_NAME = 'cnsa2-pki-audit';
const TOOL_VERSION = '0.1.0';
const TOOL_INFO_URI = 'https://github.com/PQBlocks/cnsa2-pki-auditor';
const SARIF_SCHEMA_URI = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
const CBOM_XMLNS = 'http://cyclonedx.org/schema/bom/1.6';

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

// Deterministic UUID derived from the report bytes (RFC 4122 layout, v5-style
// version nibble). Reproducible evidence: same report -> same serialNumber.
function deriveUrnUuid(seedHex) {
  const h = seedHex.slice(0, 32);
  return [
    h.slice(0, 8), h.slice(8, 12), '5' + h.slice(13, 16),
    '8' + h.slice(17, 20), h.slice(20, 32),
  ].join('-');
}

function xmlEscape(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sarifLevel(status) {
  switch (status) {
    case 'conformant': return 'note';
    case 'due':
    case 'deprecated': return 'warning';
    case 'disallowed': return 'error';
    case 'unknown': return 'warning';
    default: return 'warning';
  }
}

function reportFingerprint(report) {
  const basis = JSON.stringify({
    summary: report.summary,
    scanDate: report.scanDate,
    verdicts: (report.verdicts || []).map((v) => ({ status: v.status, reason: v.reason, evidence: v.evidence })),
  });
  return sha256Hex(basis);
}

/**
 * generateSARIF(report) -> SARIF 2.1.0 JSON string.
 * One result per inspected certificate; every result carries vuln-status=none.
 */
function generateSARIF(report) {
  if (report === null || typeof report !== 'object' || Array.isArray(report)) {
    const err = new Error('generateSARIF expects an audit report object');
    err.code = 'E_TYPE';
    throw err;
  }
  const verdicts = Array.isArray(report.verdicts) ? report.verdicts : [];
  const scanDate = typeof report.scanDate === 'string' && report.scanDate ? report.scanDate : '1970-01-01';

  const ruleId = 'CNSA2-PARAM-001';
  const sarif = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: TOOL_NAME,
          version: TOOL_VERSION,
          informationUri: TOOL_INFO_URI,
          rules: [{
            id: ruleId,
            name: 'Cnsa2ParameterFloor',
            shortDescription: { text: "CNSA 2.0 parameter-level floor check for certificate signature algorithms" },
            fullDescription: { text: 'Verifies that the certificate signature algorithm OID meets the profile strength floor and is not past its registry disallowDate as of the scan date.' },
            defaultConfiguration: { level: 'error' },
            properties: { tags: ['security', 'cryptography', 'cnsa2'] },
          }],
        },
      },
      invocations: [{ executionSuccessful: true }],
      results: verdicts.map((v, i) => ({
        ruleId,
        level: sarifLevel(v.status),
        message: { text: `${v.status}: ${v.reason || 'verdict'} (as-of ${scanDate})` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: (v.evidence && v.evidence.subject) ? `cert:${v.evidence.subject}` : `cert:index-${i}` },
          },
        }],
        partialFingerprints: { 'cnsa2-pki-audit/sha256': (v.evidence && v.evidence.sha256) || 'unknown' },
        properties: {
          'vuln-status': 'none',
          status: v.status,
          reason: v.reason || '',
          scanDate,
          fingerprint: (v.evidence && v.evidence.sha256) || '',
        },
      })),
      properties: { status: 'complete', scanDate, toolFingerprint: reportFingerprint(report) },
    }],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}

/**
 * generateCBOM(report) -> CycloneDX 1.6 CBOM XML string.
 * One cryptographic-asset component per inspected certificate; every component
 * carries vuln-status=none.
 */
function generateCBOM(report) {
  if (report === null || typeof report !== 'object' || Array.isArray(report)) {
    const err = new Error('generateCBOM expects an audit report object');
    err.code = 'E_TYPE';
    throw err;
  }
  const verdicts = Array.isArray(report.verdicts) ? report.verdicts : [];
  const scanDate = typeof report.scanDate === 'string' && report.scanDate ? report.scanDate : '1970-01-01';
  const serial = deriveUrnUuid(sha256Hex(JSON.stringify({ scanDate, summary: report.summary, n: verdicts.length }) + reportFingerprint(report)));

  const components = verdicts.map((v, i) => {
    const ev = v.evidence || {};
    const subject = ev.subject ? String(ev.subject) : `certificate-${i}`;
    const issuer = ev.issuer ? String(ev.issuer) : '';
    const sigAlg = ev.signatureAlgorithm ? String(ev.signatureAlgorithm) : 'unknown';
    const name = `${subject} (${sigAlg})`;
    const bomRef = `cert-${i}-${(ev.sha256 || sha256Hex(String(i))).slice(0, 16)}`;
    return [
      '    <component type="cryptographic-asset" bom-ref="' + xmlEscape(bomRef) + '">',
      `      <name>${xmlEscape(name)}</name>`,
      '      <properties>',
      '        <property name="vuln-status">none</property>',
      `        <property name="cnsa2-pki-audit:verdict">${xmlEscape(v.status || 'unknown')}</property>`,
      `        <property name="cnsa2-pki-audit:reason">${xmlEscape(v.reason || '')}</property>`,
      `        <property name="cnsa2-pki-audit:scanDate">${xmlEscape(scanDate)}</property>`,
      ev.sha256 ? `        <property name="cnsa2-pki-audit:fingerprint-sha256">${xmlEscape(ev.sha256)}</property>` : '',
      '      </properties>',
      '      <cryptoProperties>',
      '        <assetType>certificate</assetType>',
      '        <certificateProperties>',
      `          <subjectName>${xmlEscape(subject)}</subjectName>`,
      issuer ? `          <issuerName>${xmlEscape(issuer)}</issuerName>` : '',
      ev.notBefore ? `          <notValidBefore>${xmlEscape(ev.notBefore)}</notValidBefore>` : '',
      ev.notAfter ? `          <notValidAfter>${xmlEscape(ev.notAfter)}</notValidAfter>` : '',
      '          <certificateFormat>X.509</certificateFormat>',
      '        </certificateProperties>',
      '      </cryptoProperties>',
      '    </component>',
    ].filter(Boolean).join('\n');
  });

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<bom xmlns="${CBOM_XMLNS}" serialNumber="urn:uuid:${serial}" version="1">`,
    '  <metadata>',
    `    <timestamp>${xmlEscape(scanDate)}T00:00:00Z</timestamp>`,
    '    <component type="application" bom-ref="cnsa2-pki-audit-tool">',
    `      <name>${TOOL_NAME}</name>`,
    `      <version>${TOOL_VERSION}</version>`,
    '    </component>',
    `    <properties><property name="cnsa2-pki-audit:scanDate">${xmlEscape(scanDate)}</property></properties>`,
    '  </metadata>',
    components.length ? '  <components>' : '  <components/>',
    ...components,
    components.length ? '  </components>' : '',
    '</bom>',
    '',
  ].filter((l) => l !== '').join('\n');
}

/**
 * buildReport(summary, findings) -> AuditReport (spec §1 AuditReport).
 * A structural subtype of AuditEstateResult: {summary, findings} only.
 * Throws Error with .code === 'E_TYPE' on non-object summary / non-array
 * findings / non-numeric summary fields.
 */
const SUMMARY_KEYS = ['total', 'conformant', 'due', 'deprecated', 'disallowed', 'unknown', 'outOfScope', 'skipped', 'duplicates', 'errors'];

function buildReport(summary, findings) {
  if (summary === null || typeof summary !== 'object' || Array.isArray(summary)) {
    const err = new Error('buildReport expects a summary object');
    err.code = 'E_TYPE';
    throw err;
  }
  for (const key of SUMMARY_KEYS) {
    if (typeof summary[key] !== 'number' || Number.isNaN(summary[key])) {
      const err = new Error(`buildReport: summary.${key} must be a number`);
      err.code = 'E_TYPE';
      throw err;
    }
  }
  if (!Array.isArray(findings)) {
    const err = new Error('buildReport expects findings to be an array');
    err.code = 'E_TYPE';
    throw err;
  }
  return { summary: { ...summary }, findings: findings.slice() };
}

module.exports = { generateSARIF, generateCBOM, buildReport };
