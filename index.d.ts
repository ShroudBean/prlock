export type Ecosystem = 'npm' | 'pnpm' | 'yarn' | 'cargo' | 'uv' | 'poetry' | 'go' | 'alpine' | 'debian' | 'ubuntu' | 'iac';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Format = 'text' | 'markdown' | 'json' | 'sarif' | 'cyclonedx' | 'html';

export interface PackageEntry {
  ecosystem: Exclude<Ecosystem, 'iac'>;
  name: string;
  version: string;
  resolved: string | null;
  integrity: string | null;
  integrityAlgo: string | null;
  artifactHashes?: Record<string, string>;
  license?: string | null;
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
  line?: number;
  advisoryId?: string;
  aliases?: string[];
  cves?: string[];
  kev?: boolean;
  epss?: number | null;
  epssPercentile?: number | null;
  fixedVersion?: string | null;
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
  allowedSchemes?: string[];
  strictRegistry?: boolean;
  blockGit?: boolean;
  blockLocal?: boolean;
  denyPackages?: string[];
  denyLicenses?: string[];
  allowLicenses?: string[];
  ignoreRules?: string[];
  ignorePackages?: string[];
  baseRef?: string | null;
  headRef?: string | null;
}

export interface PrlockConfig {
  failOn?: Severity | 'none';
  format?: Format;
  allowedHosts?: string[];
  allowedSchemes?: string[];
  strictRegistry?: boolean;
  blockGit?: boolean;
  blockLocal?: boolean;
  denyPackages?: string[];
  denyLicenses?: string[];
  allowLicenses?: string[];
  ignoreRules?: string[];
  ignorePackages?: string[];
  osv?: boolean;
  osvDb?: string;
  enrich?: boolean;
  kevFile?: string;
  epssFile?: string;
  typosquat?: boolean;
  scanCode?: boolean;
  scanIac?: boolean;
  onlyNew?: boolean;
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

export function checkPolicyRisks(
  entries: PackageEntry[],
  file: string,
  options?: Pick<AnalysisOptions, 'denyPackages' | 'denyLicenses' | 'allowLicenses'>
): Finding[];
export function mergeFindingsIntoReport(
  report: LockfileReport,
  extraFindings: Finding[],
  options?: Pick<AnalysisOptions, 'ignoreRules' | 'ignorePackages'>
): LockfileReport;

export function toOsvEcosystem(ecosystem: string): string | null;
export function vulnAffectsPackage(vuln: unknown, osvEco: string, pkgName: string, version: string): boolean;
export function loadOsvDatabase(dbPath: string): unknown[];
export function loadKevFile(filePath: string): Set<string>;
export function loadEpssFile(filePath: string): Map<string, { epss: number; percentile: number | null }>;
export function queryOsvOnline(entries: PackageEntry[]): Promise<Map<string, unknown[]>>;
export function queryOsvOffline(entries: PackageEntry[], dbRecords: unknown[]): Map<string, unknown[]>;
export function fetchKevOnline(): Promise<Set<string>>;
export function fetchEpssOnline(cveIds: string[]): Promise<Map<string, { epss: number; percentile: number | null }>>;
export function buildOsvFindings(
  entries: PackageEntry[],
  matches: Map<string, unknown[]>,
  options: {
    file: string;
    kevSet?: Set<string> | null;
    epssMap?: Map<string, { epss: number; percentile: number | null }> | null;
  }
): { findings: Finding[]; vulnerabilities: unknown[] };

export function detectTyposquat(name: string, ecosystem: string): string | null;
export function checkTyposquats(entries: PackageEntry[], file: string): Finding[];
export function deobfuscateJsSnippet(src: string): { normalized: string; revealed: string[] };
export function scanPythonSource(content: string, relPath: string, isSetupPy?: boolean): string | null;
export function scanCargoSource(content: string, relPath: string, isBuildRs?: boolean): string | null;
export function scanInstalledPackages(
  baseDir: string,
  entries: PackageEntry[],
  file: string
): { findings: Finding[]; scannedPackages: number; skippedPackages: number; licenses: Map<string, string> };

export function discoverIacFiles(
  cwd: string,
  options?: { recursive?: boolean }
): Array<{ relPath: string; kind: 'dockerfile' | 'workflow' }>;
export function scanDockerfile(content: string, file: string): LockfileReport;
export function scanWorkflow(content: string, file: string): LockfileReport;
export function scanIacWorkspace(
  cwd: string,
  options?: { recursive?: boolean; ignoreRules?: string[] }
): LockfileReport[];

export function buildPurl(entry: Pick<PackageEntry, 'ecosystem' | 'name' | 'version'>): string;
export function buildCycloneDxSbom(
  inputs: Array<{ packages: PackageEntry[]; vulnerabilities?: unknown[] }>,
  options?: { version?: string }
): string;

export function formatHtml(
  reports: LockfileReport[],
  options?: { version?: string }
): string;
export function tokenizeJs(src: string): Array<{ type: 'ident' | 'string' | 'punct'; value: string; line: number }>;
export function analyzeJsIndirection(src: string): string[];
export function loadReputationFile(filePath: string): Record<string, unknown>;
export function fetchReputationOnline(entries: PackageEntry[]): Promise<Map<string, unknown>>;
export function evaluateReputation(
  entries: PackageEntry[],
  repData: Map<string, unknown> | Record<string, unknown>,
  file: string
): Finding[];
export function parseTarEntries(input: Buffer): Array<{ name: string; type: string; data: Buffer }>;
export function parseApkInstalled(text: string): Array<{ name: string; version: string; license: string | null; origin: string | null }>;
export function parseDpkgStatus(text: string): Array<{ name: string; version: string; license: string | null; source: string | null }>;
export function scanImageTar(tarPath: string): {
  os: { id: string | null; versionId: string | null; osvEcosystem: string | null };
  layersScanned: number;
  packages: PackageEntry[];
};
export function scanTerraform(content: string, file: string): LockfileReport;
export function scanKubernetesYaml(content: string, file: string, kind?: 'kubernetes' | 'helm'): LockfileReport;
export function collectImportedPackages(cwd: string): Set<string>;
export function classifyReachability(entry: PackageEntry, imported: Set<string>): 'direct' | 'transitive' | 'unused';
export function buildFixPlan(reports: LockfileReport[]): {
  count: number;
  upgrades: Array<{ ecosystem: string; packageName: string; fromVersion: string | null; toVersion: string; command: string; advisories: string[]; file: string }>;
};
export function applyPackageJsonFixes(cwd: string, plan: { upgrades: Array<{ ecosystem: string; packageName: string; toVersion: string }> }): string[];
export function buildComplianceReport(
  reports: LockfileReport[],
  framework: 'soc2' | 'iso27001' | 'nist'
): {
  framework: string;
  name: string;
  overallStatus: 'pass' | 'fail';
  controls: Array<{ id: string; title: string; status: 'pass' | 'fail'; findingCount: number; rulesTriggered: string[] }>;
};
export function detectContainerRuntime(): 'docker' | 'podman' | null;
export function buildSandboxArgs(targetDir: string, image?: string): string[];
export function buildTraceSandboxArgs(targetDir: string, probePath: string, scriptRelPath: string, image?: string): string[];
export function parseBehaviorTrace(stderrText: string): Array<{ kind: string; detail: string }>;
export function runSandboxCheck(
  targetDir: string,
  options?: { runtime?: 'docker' | 'podman' | null; image?: string; traceScript?: string | null; probePath?: string }
): { available: boolean; runtime: string | null; passed: boolean; findings: Finding[]; events: Array<{ kind: string; detail: string }>; message: string };

export function scanComposeOrCloudFormation(content: string, file: string, kind: 'compose' | 'cloudformation'): LockfileReport;
export function scaffoldWatchWorkflow(cwd: string, options?: { overwrite?: boolean }): string;
export function buildWebhookPayload(webhookUrl: string, reports: LockfileReport[]): Record<string, unknown>;
export function sendWebhookAlert(webhookUrl: string, reports: LockfileReport[]): Promise<Record<string, unknown>>;
export function buildFixPrContent(plan: { upgrades: unknown[] }, updatedSpecs: string[]): { title: string; body: string };
export function openFixPullRequest(
  cwd: string,
  plan: { upgrades: Array<{ ecosystem: string; packageName: string; toVersion: string; fromVersion?: string | null; command?: string; advisories?: string[] }> },
  options?: { base?: string; branch?: string; dryRun?: boolean }
): Promise<{ created: boolean; dryRun?: boolean; branch?: string; base?: string; title?: string; body?: string; updatedSpecs?: string[]; reason?: string; url: string | null }>;
export function maskSecret(raw: string): string;
export function scanTextForSecrets(content: string, file: string): Finding[];
export function scanSecretsWorkspace(cwd: string, options?: { ignoreRules?: string[] }): LockfileReport[];
export function parseImageRef(rawRef: string): { registry: string; repository: string; tag: string };
export function pullAndScanImage(
  imageRef: string,
  options?: { maxBytes?: number }
): Promise<{ image: string; os: { id: string | null; versionId: string | null; osvEcosystem: string | null }; layersScanned: number; bytesDownloaded: number; packages: PackageEntry[] }>;
export function startLocalDashboard(
  runScan: () => Promise<LockfileReport[]> | LockfileReport[],
  options?: { port?: number; version?: string }
): Promise<{ server: unknown; url: string }>;
export function formatReport(
  reports: LockfileReport[],
  format?: Format,
  options?: {
    color?: boolean;
    version?: string;
    sbomInputs?: Array<{ packages: PackageEntry[]; vulnerabilities?: unknown[] }>;
  }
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
