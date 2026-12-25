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
  redactUrl,
  shouldFail,
  filterFindings,
} from './src/analyze.js';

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
