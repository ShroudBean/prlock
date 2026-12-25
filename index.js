export {
  detectEcosystem,
  parseLockfile,
  LOCKFILE_PATTERNS,
} from './src/parsers.js';

export {
  RULES,
  SEVERITIES,
  SEVERITY_ORDER,
  compareVersions,
  diffLockfiles,
  auditLockfile,
  checkPolicyRisks,
  mergeFindingsIntoReport,
  redactUrl,
  shouldFail,
  filterFindings,
} from './src/analyze.js';

export {
  toOsvEcosystem,
  vulnAffectsPackage,
  loadOsvDatabase,
  loadKevFile,
  loadEpssFile,
  queryOsvOnline,
  queryOsvOffline,
  fetchKevOnline,
  fetchEpssOnline,
  buildOsvFindings,
} from './src/osv.js';

export {
  detectTyposquat,
  checkTyposquats,
  deobfuscateJsSnippet,
  scanPythonSource,
  scanCargoSource,
  scanInstalledPackages,
} from './src/behavior.js';

export {
  discoverIacFiles,
  scanDockerfile,
  scanWorkflow,
  scanIacWorkspace,
} from './src/iac.js';

export {
  buildPurl,
  buildCycloneDxSbom,
} from './src/sbom.js';

export {
  formatHtml,
} from './src/html.js';

export {
  formatReport,
  formatText,
  formatMarkdown,
  formatJson,
  formatSarif,
} from './src/formatters.js';

export {
  discoverLockfiles,
  loadConfig,
  resolveGitRefs,
  readFileAtRef,
} from './src/git.js';
