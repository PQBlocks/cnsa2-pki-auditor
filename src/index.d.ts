/**
 * Type definitions for the r1-cnsa2-pki-auditor public surface.
 *
 * Scope note (S8): this file exists to type the ProgressEvent contract and the
 * `auditEstate` facade types it flows through. The full nine-export typing
 * surface lands with S11/S12; nothing beyond this contract is claimed yet.
 */

export interface ProgressEvent {
  /** Pipeline stage at which the event fires. */
  stage: 'walk' | 'parse' | 'verdict' | 'emit' | 'done';
  /** File being processed; absent for 'emit' and 'done'. */
  file?: string;
  /** 0-based position of this event within its stage. */
  index: number;
  /** Set only when the stage knows its size ('walk' and 'parse'). */
  total?: number;
}

export interface CertificateVerdict {
  status: 'conformant' | 'due' | 'deprecated' | 'disallowed' | 'unknown';
  reason?: string;
  evidence?: object;
  /** ISO 'YYYY-MM-DD' as-of day; echoes the effective scanDate. */
  timestamp?: string;
}

export interface AuditSummary {
  total: number;
  conformant: number;
  due: number;
  deprecated: number;
  disallowed: number;
  unknown: number;
  outOfScope: number;
  skipped: number;
  duplicates: number;
  errors: number;
}

export interface AuditOptions {
  paths?: string[];
  roots?: string[];
  bundles?: string[];
  /** Buyer's compliance horizon. Required; ISO 'YYYY-MM-DD' or a Date. */
  deadline: Date | string;
  profile?: 'cnsa2.0' | 'cnsa-2.0' | 'fips-140-2' | 'fips1402';
  format?: 'pem' | 'der' | 'pkcs12';
  pkcs12Password?: string;
  registryPath?: string;
  failOn?: 'due' | 'deprecated' | 'disallowed' | 'unknown';
  verifySignatures?: boolean;
  /** Verdict as-of day (ISO 'YYYY-MM-DD'). Default: UTC day of the run. */
  scanDate?: string;
  maxFileBytes?: number;
  maxFiles?: number;
  onProgress?: (ev: ProgressEvent) => void;
  timeoutMs?: number;
}

export interface AuditEstateResult {
  summary: AuditSummary;
  findings: object[];
  verdicts: CertificateVerdict[];
  reportPath: string;
  sarifPath?: string;
  cbomPath?: string;
  /** ISO 'YYYY-MM-DD' as-of day used for every verdict. */
  scanDate: string;
}

export declare function auditEstate(options: AuditOptions): Promise<AuditEstateResult>;
