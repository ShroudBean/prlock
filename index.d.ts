export type Ecosystem = 'npm' | 'pnpm' | 'cargo' | 'uv';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Format = 'text' | 'markdown' | 'json' | 'sarif';

export interface PackageEntry {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  resolved: string | null;
  integrity: string | null;
  integrityAlgo: string | null;
  artifactHashes?: Record<string, string>;
  hasInstallScript: boolean;
  inBundle?: boolean;
  dev: boolean;
  optional: boolean;
  sourceType: 'registry' | 'git' | 'tarball' | 'local' | 'unknown';
  location: string;
  host: string | null;
  isLocal: boolean;
  isGit: boolean;
  isPinnedGit: boolean;
}

export interface ParsedLockfile {
  ecosystem: Ecosystem;
  lockfileVersion: string | null;
  packages: PackageEntry[];
}

export interface RuleDefinition {
  id: string;
  severity: Severity;
  title: string;
  description: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  message: string;
  hint: string;
  ecosystem: Ecosystem;
  file: string;
  packageName: string;
  fromVersion: string | null;
  toVersion: string | null;
  location: string | null;
  resolved: string | null;
}

export interface PackageChange {
  kind: 'added' | 'removed' | 'upgraded' | 'downgraded' | 'modified' | 'duplicate-added';
  name: string;
  fromVersion: string | null;
  toVersion: string | null;
  bump: 'major' | 'minor' | 'patch' | 'prerelease' | 'other' | null;
  location: string | null;
}

export interface ReportSummary {
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  added: number;
  removed: number;
  upgraded: number;
  downgraded: number;
  modified: number;
  duplicateAdded: number;
  unchanged: number;
}

export interface LockfileReport {
  schemaVersion: 1;
  mode: 'diff' | 'audit';
  file: string;
  ecosystem: Ecosystem;
  baseRef?: string | null;
  headRef?: string | null;
  summary: ReportSummary;
  findings: Finding[];
  changes: PackageChange[];
}

export interface AnalysisOptions {
  file?: string;
  allowedHosts?: string[];
  ignoreRules?: string[];
  ignorePackages?: string[];
  baseRef?: string | null;
  headRef?: string | null;
}

export interface PrlockConfig {
  failOn?: Severity | 'none';
  format?: Format;
  allowedHosts?: string[];
  ignoreRules?: string[];
  ignorePackages?: string[];
}

export const LOCKFILE_PATTERNS: readonly string[];
export const RULES: Record<string, RuleDefinition>;
export const SEVERITIES: readonly Severity[];
export const SEVERITY_ORDER: Record<Severity, number>;

export function detectEcosystem(filePath: string): Ecosystem | null;
export function parseLockfile(content: string, filePathOrEcosystem: string): ParsedLockfile;
export function compareVersions(a: string, b: string): number;
export function redactUrl(rawUrl: string | null | undefined): string | null;
export function diffLockfiles(
  before: ParsedLockfile,
  after: ParsedLockfile,
  options?: AnalysisOptions
): LockfileReport;
export function auditLockfile(
  lockfile: ParsedLockfile,
  options?: AnalysisOptions
): LockfileReport;
export function filterFindings(
  findings: Finding[],
  options?: Pick<AnalysisOptions, 'ignoreRules' | 'ignorePackages'>
): Finding[];
export function shouldFail(
  reports: LockfileReport[],
  failOn: Severity | 'none'
): boolean;

export function formatReport(
  reports: LockfileReport[],
  format?: Format,
  options?: { color?: boolean; version?: string }
): string;
export function formatText(
  reports: LockfileReport[],
  options?: { color?: boolean }
): string;
export function formatMarkdown(reports: LockfileReport[]): string;
export function formatJson(reports: LockfileReport[]): string;
export function formatSarif(
  reports: LockfileReport[],
  options?: { version?: string }
): string;

export function discoverLockfiles(
  cwd: string,
  options?: { recursive?: boolean }
): string[];
export function loadConfig(cwd: string, explicitPath?: string | null): PrlockConfig;
export function resolveGitRefs(
  cwd: string,
  options?: { base?: string | null; head?: string | null }
): { baseRef: string | null; headRef: string | null; useWorkingTree: boolean; isGitRepo: boolean };
export function readFileAtRef(cwd: string, ref: string, filePath: string): string | null;
