export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low']);

export const SEVERITY_ORDER = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

const HASH_STRENGTH = Object.freeze({
  md5: 1,
  sha1: 2,
  sha256: 3,
  sha384: 4,
  sha512: 5,
});

const DEFAULT_ALLOWED_HOSTS = Object.freeze({
  npm: ['registry.npmjs.org', 'registry.yarnpkg.com'],
  pnpm: ['registry.npmjs.org', 'registry.yarnpkg.com'],
  yarn: ['registry.yarnpkg.com', 'registry.npmjs.org'],
  cargo: ['crates.io', 'index.crates.io', 'static.crates.io'],
  uv: ['pypi.org', 'files.pythonhosted.org'],
  poetry: ['pypi.org', 'files.pythonhosted.org'],
  go: ['proxy.golang.org', 'sum.golang.org', 'github.com', 'golang.org', 'gopkg.in', 'go.uber.org'],
});

export const RULES = Object.freeze({
  PRL001: {
    id: 'PRL001',
    severity: 'critical',
    title: 'Same-version integrity change',
    description: 'Package kept the exact same version while its cryptographic integrity hash changed.',
  },
  PRL002: {
    id: 'PRL002',
    severity: 'high',
    title: 'New install script',
    description: 'Package introduced lifecycle/install script execution (preinstall/install/postinstall or requiresBuild).',
  },
  PRL003: {
    id: 'PRL003',
    severity: 'high',
    title: 'Registry or source host changed',
    description: 'Package switched download host or registry origin compared to the base lockfile.',
  },
  PRL004: {
    id: 'PRL004',
    severity: 'high',
    title: 'Insecure or non-registry source',
    description: 'Package uses plaintext HTTP, insecure git transport, raw tarball URL, or local filesystem path.',
  },
  PRL005: {
    id: 'PRL005',
    severity: 'high',
    title: 'Integrity hash removed or weakened',
    description: 'Package lost its cryptographic hash or downgraded to a weaker algorithm (e.g. sha512 to sha1).',
  },
  PRL006: {
    id: 'PRL006',
    severity: 'medium',
    title: 'Package downgraded',
    description: 'Package moved to an older version than the base lockfile.',
  },
  PRL007: {
    id: 'PRL007',
    severity: 'medium',
    title: 'Major version jump',
    description: 'Package jumped across major versions, increasing breaking-change and behavior-shift risk.',
  },
  PRL008: {
    id: 'PRL008',
    severity: 'medium',
    title: 'Missing integrity hash',
    description: 'Non-local package entry has no cryptographic integrity hash or checksum.',
  },
  PRL009: {
    id: 'PRL009',
    severity: 'low',
    title: 'Duplicate version introduced',
    description: 'An additional version of an already-present package was introduced in the dependency graph.',
  },
  PRL010: {
    id: 'PRL010',
    severity: 'medium',
    title: 'Unpinned git dependency',
    description: 'Git dependency is not pinned to a full 40- or 64-character commit hash.',
  },
  PRL011: {
    id: 'PRL011',
    severity: 'high',
    title: 'Embedded credential in resolved URL',
    description: 'Resolved URL contains userinfo credentials or a token-like query parameter.',
  },
  PRL012: {
    id: 'PRL012',
    severity: 'critical',
    title: 'Known malicious package',
    description: 'Package matches a MAL- malware advisory in the Open Source Vulnerabilities (OSV) database.',
  },
  PRL013: {
    id: 'PRL013',
    severity: 'high',
    title: 'Known vulnerability (OSV/CVE)',
    description: 'Package version matches a known security advisory in OSV, optionally enriched with CISA KEV and FIRST EPSS.',
  },
  PRL014: {
    id: 'PRL014',
    severity: 'medium',
    title: 'Potential typosquatting',
    description: 'Package name closely resembles a widely used package in the same ecosystem.',
  },
  PRL015: {
    id: 'PRL015',
    severity: 'high',
    title: 'Suspicious install script',
    description: 'Installed package lifecycle script invokes risky commands (download-exec, encoded payload, or credential paths).',
  },
  PRL016: {
    id: 'PRL016',
    severity: 'critical',
    title: 'Potential secret exfiltration',
    description: 'Installed package reads environment variables or credential files and performs outbound network calls in the same file.',
  },
  PRL017: {
    id: 'PRL017',
    severity: 'high',
    title: 'Dynamic execution or obfuscation',
    description: 'Installed package combines eval/Function with decoding, hex escape blobs, or an obfuscated install script.',
  },
  PRL018: {
    id: 'PRL018',
    severity: 'medium',
    title: 'Raw IP or webhook endpoint',
    description: 'Installed package connects to a hardcoded public IP address or webhook/pastebin-style endpoint.',
  },
  PRL019: {
    id: 'PRL019',
    severity: 'high',
    title: 'Disallowed package license',
    description: 'Package license violates the configured allowLicenses or denyLicenses policy.',
  },
  PRL020: {
    id: 'PRL020',
    severity: 'medium',
    title: 'Container runs as root',
    description: 'Final Dockerfile stage does not switch to a non-root USER.',
  },
  PRL021: {
    id: 'PRL021',
    severity: 'medium',
    title: 'Unpinned container base image',
    description: 'Dockerfile FROM instruction uses :latest or omits a version tag and digest.',
  },
  PRL022: {
    id: 'PRL022',
    severity: 'high',
    title: 'Remote script piped to shell in Dockerfile',
    description: 'Dockerfile RUN instruction pipes curl/wget output directly into a shell.',
  },
  PRL023: {
    id: 'PRL023',
    severity: 'high',
    title: 'Secret-like ENV or ARG in Dockerfile',
    description: 'Dockerfile exposes a secret-named variable via ENV or ARG.',
  },
  PRL024: {
    id: 'PRL024',
    severity: 'medium',
    title: 'Remote URL used with ADD in Dockerfile',
    description: 'Dockerfile uses ADD with an unverified remote HTTP/HTTPS URL.',
  },
  PRL025: {
    id: 'PRL025',
    severity: 'high',
    title: 'Unpinned GitHub Action reference',
    description: 'Workflow action uses a mutable tag or branch instead of a 40-character commit SHA or sha256 digest.',
  },
  PRL026: {
    id: 'PRL026',
    severity: 'high',
    title: 'Remote script piped to shell in workflow',
    description: 'GitHub Actions run step pipes curl/wget output directly into a shell.',
  },
  PRL027: {
    id: 'PRL027',
    severity: 'critical',
    title: 'Unsafe pull_request_target checkout',
    description: 'Workflow triggered by pull_request_target checks out untrusted PR head code.',
  },
  PRL028: {
    id: 'PRL028',
    severity: 'high',
    title: 'Overly broad workflow permissions',
    description: 'GitHub Actions workflow grants permissions: write-all.',
  },
  PRL029: {
    id: 'PRL029',
    severity: 'critical',
    title: 'Denied package policy violation',
    description: 'Package matches a configured denyPackages rule.',
  },
  PRL030: {
    id: 'PRL030',
    severity: 'high',
    title: 'Obfuscated sensitive API or URL',
    description: 'Static JS deobfuscation (string folding, bracket normalization, or literal decoding) revealed a hidden sensitive API, credential access, or URL.',
  },
  PRL031: {
    id: 'PRL031',
    severity: 'high',
    title: 'Suspicious Python package behavior',
    description: 'Installed Python package setup.py or source performs risky install hooks, encoded exec/eval, or credential/network exfiltration.',
  },
  PRL032: {
    id: 'PRL032',
    severity: 'high',
    title: 'Suspicious Rust build script or proc-macro',
    description: 'Cargo build.rs or proc-macro crate runs shell/download commands or combines credential/env access with outbound network calls.',
  },
  PRL033: {
    id: 'PRL033',
    severity: 'high',
    title: 'JS AST risky indirection',
    description: 'Lexical JS analysis detected aliased dangerous globals, computed global calls, or dynamic non-literal import().',
  },
  PRL034: {
    id: 'PRL034',
    severity: 'medium',
    title: 'Low-reputation or newly published package',
    description: 'Package is newly created (< 14 days), deprecated/yanked, or missing source repository metadata.',
  },
  PRL035: {
    id: 'PRL035',
    severity: 'high',
    title: 'Maintainer change or publish spike',
    description: 'Package shows maintainer ownership turnover or an unusual burst of releases in the past 7 days.',
  },
  PRL036: {
    id: 'PRL036',
    severity: 'high',
    title: 'Terraform security misconfiguration',
    description: 'Terraform config exposes sensitive ports to 0.0.0.0/0, disables encryption, grants wildcard IAM, or hardcodes a secret.',
  },
  PRL037: {
    id: 'PRL037',
    severity: 'high',
    title: 'Kubernetes security misconfiguration',
    description: 'Kubernetes manifest enables privileged mode, host namespaces, root user, privilege escalation, unpinned image, or hardcoded secret env.',
  },
  PRL038: {
    id: 'PRL038',
    severity: 'high',
    title: 'Helm chart security misconfiguration',
    description: 'Helm template or values file introduces privileged containers, root execution, host namespaces, unpinned images, or hardcoded secrets.',
  },
  PRL039: {
    id: 'PRL039',
    severity: 'critical',
    title: 'Sandbox execution anomaly',
    description: 'Isolated container dry-run or runtime behavior trace flagged suspicious activity during --sandbox / --sandbox-trace.',
  },
  PRL040: {
    id: 'PRL040',
    severity: 'high',
    title: 'Docker Compose or CloudFormation misconfiguration',
    description: 'Compose or CloudFormation template enables privileged/host mode, exposes sensitive ports, disables encryption, or hardcodes secrets.',
  },
  PRL041: {
    id: 'PRL041',
    severity: 'critical',
    title: 'Hardcoded secret or private key',
    description: 'Project file appears to contain a leaked API token, cloud access key, or private key block (always masked in output).',
  },
});

const SECRET_QUERY_KEYS = /^(?:token|auth|auth[-_]?token|access[-_]?token|private[-_]?token|api[-_]?key|apikey|key|secret|client[-_]?secret|aws[-_]?secret|github[-_]?token|npm[-_]?token|password|pat|sig|signature|x-amz-signature|x-goog-signature)$/i;

/**
 * Redact embedded credentials and sensitive query parameters from URLs.
 * @param {string | null | undefined} rawUrl
 * @returns {string | null}
 */
export function redactUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const prefixMatch = rawUrl.match(/^((?:git|registry|sparse)\+)/i);
  const prefix = prefixMatch ? prefixMatch[1] : '';
  const body = prefix ? rawUrl.slice(prefix.length) : rawUrl;
  try {
    const parsed = new URL(body);
    if (parsed.username || parsed.password) {
      parsed.username = '***';
      parsed.password = parsed.password ? '***' : '';
    }
    for (const key of [...parsed.searchParams.keys()]) {
      if (SECRET_QUERY_KEYS.test(key)) {
        parsed.searchParams.set(key, '***');
      }
    }
    return `${prefix}${parsed.toString()}`;
  } catch {
    return rawUrl
      .replace(/\/\/([^/@\s:]+):([^/@\s]+)@/, '//***:***@')
      .replace(/\/\/(?!git@)([^/@\s:]+)@/, '//***@')
      .replace(/([?&](?:token|auth|auth[-_]?token|access[-_]?token|private[-_]?token|api[-_]?key|apikey|key|secret|client[-_]?secret|aws[-_]?secret|github[-_]?token|npm[-_]?token|password|pat|sig|signature|x-amz-signature|x-goog-signature)=)[^&#\s]*/gi, '$1***');
  }
}

/**
 * Detect whether a resolved URL contains embedded userinfo or secret query params.
 * @param {string | null | undefined} rawUrl
 * @returns {boolean}
 */
function hasEmbeddedCredential(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const body = rawUrl.replace(/^(git|registry|sparse)\+/i, '');
  if (/^ssh:\/\/git@|^git@/i.test(body)) return false;
  try {
    const parsed = new URL(body);
    if (parsed.username && !(parsed.protocol === 'ssh:' && parsed.username === 'git')) {
      return true;
    }
    if (parsed.password) return true;
    for (const key of parsed.searchParams.keys()) {
      if (SECRET_QUERY_KEYS.test(key)) return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Parse a semver / PEP-440-like version into comparable parts.
 * @param {string} v
 */
function parseVersion(v) {
  const cleaned = String(v || '').trim().replace(/^v/i, '').split('+')[0];
  const dashIdx = cleaned.indexOf('-');
  const main = dashIdx >= 0 ? cleaned.slice(0, dashIdx) : cleaned;
  const pre = dashIdx >= 0 ? cleaned.slice(dashIdx + 1) : '';
  // Handle PEP 440 pre-release tags like 1.2.0rc1, 1.2.0a1, 1.2.0b2, 1.2.0.dev1
  const pepMatch = main.match(/^(\d+(?:\.\d+)*)(?:(a|alpha|b|beta|rc|\.dev|\.?post)(\d*))?$/i);
  if (pepMatch) {
    const nums = pepMatch[1].split('.').map((n) => Number.parseInt(n, 10));
    const tag = (pepMatch[2] || '').toLowerCase();
    const tagNum = pepMatch[3] ? Number.parseInt(pepMatch[3], 10) : 0;
    const isPost = tag.includes('post');
    const preTag = !pre && tag && !isPost ? `${tag}.${tagNum}` : pre;
    return { valid: true, nums, pre: preTag, isPost, postNum: isPost ? tagNum : 0 };
  }
  const simpleNums = main.split('.').map((part) => (/^\d+$/.test(part) ? Number.parseInt(part, 10) : NaN));
  if (simpleNums.length > 0 && simpleNums.every((n) => !Number.isNaN(n))) {
    return { valid: true, nums: simpleNums, pre, isPost: false, postNum: 0 };
  }
  return { valid: false, raw: cleaned };
}

/**
 * Compare two version strings: returns -1 if a < b, 0 if equal, 1 if a > b.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function compareVersions(a, b) {
  if (a === b) return 0;
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa.valid || !pb.valid) {
    return String(a).localeCompare(String(b));
  }
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }
  if (pa.pre && !pb.pre) return -1;
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && pb.pre && pa.pre !== pb.pre) {
    const ta = pa.pre.split('.');
    const tb = pb.pre.split('.');
    const pLen = Math.max(ta.length, tb.length);
    for (let i = 0; i < pLen; i++) {
      if (ta[i] === undefined) return -1;
      if (tb[i] === undefined) return 1;
      const aNum = /^\d+$/.test(ta[i]);
      const bNum = /^\d+$/.test(tb[i]);
      if (aNum && bNum) {
        const diff = Number(ta[i]) - Number(tb[i]);
        if (diff !== 0) return diff < 0 ? -1 : 1;
      } else if (aNum !== bNum) {
        return aNum ? -1 : 1;
      } else if (ta[i] !== tb[i]) {
        return ta[i] < tb[i] ? -1 : 1;
      }
    }
  }
  if (pa.isPost !== pb.isPost) return pa.isPost ? 1 : -1;
  if (pa.postNum !== pb.postNum) return pa.postNum < pb.postNum ? -1 : 1;
  return 0;
}

/**
 * Classify a version upgrade bump type.
 * @param {string} fromVer
 * @param {string} toVer
 * @returns {'major' | 'minor' | 'patch' | 'prerelease' | 'other'}
 */
function classifyBump(fromVer, toVer) {
  const a = parseVersion(fromVer);
  const b = parseVersion(toVer);
  if (!a.valid || !b.valid) return 'other';
  const a0 = a.nums[0] ?? 0;
  const b0 = b.nums[0] ?? 0;
  const a1 = a.nums[1] ?? 0;
  const b1 = b.nums[1] ?? 0;
  const a2 = a.nums[2] ?? 0;
  const b2 = b.nums[2] ?? 0;
  if (a0 !== b0) return 'major';
  if (a1 !== b1) return 'minor';
  if (a2 !== b2) return 'patch';
  if (a.pre !== b.pre) return 'prerelease';
  return 'other';
}

function isLocalhostHost(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

function isInsecureOrNonRegistrySource(entry, allowedHosts, policy = {}) {
  if (!entry.resolved) return null;
  const body = entry.resolved.replace(/^(git|registry|sparse)\+/i, '');
  if (entry.isLocal) {
    if (policy.blockLocal) {
      return `uses blocked local filesystem source (${entry.resolved})`;
    }
    // Workspace root/member entries are normal in Cargo.lock (no source) and uv.lock/poetry.lock (virtual/editable)
    if (entry.ecosystem === 'cargo') return null;
    if ((entry.ecosystem === 'uv' || entry.ecosystem === 'poetry') && /^(virtual|editable):/i.test(body)) return null;
    return `uses local filesystem source (${entry.resolved})`;
  }
  if (entry.isGit && policy.blockGit) {
    return `uses blocked git dependency (${redactUrl(entry.resolved)})`;
  }
  if (Array.isArray(policy.allowedSchemes) && policy.allowedSchemes.length > 0 && !entry.isGit) {
    const schemeMatch = body.match(/^([a-z][a-z0-9+.-]*:)/i);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toLowerCase();
      const allowed = new Set(
        policy.allowedSchemes.map((s) => {
          const t = String(s).trim().toLowerCase();
          return t.endsWith(':') ? t : `${t}:`;
        })
      );
      if (!allowed.has(scheme)) {
        return `uses disallowed URL scheme "${scheme}" (${redactUrl(entry.resolved)})`;
      }
    }
  }
  if (/^http:\/\//i.test(body) && !isLocalhostHost(entry.host)) {
    return `uses plaintext HTTP (${redactUrl(entry.resolved)})`;
  }
  if (entry.sourceType === 'tarball') {
    const isAllowed = entry.host && allowedHosts.has(entry.host);
    if (!isAllowed) {
      return `uses direct tarball URL outside allowed registries (${redactUrl(entry.resolved)})`;
    }
  }
  if (policy.strictRegistry && entry.sourceType === 'registry') {
    if (!entry.host || !allowedHosts.has(entry.host)) {
      return `uses registry host "${entry.host ?? 'unknown'}" outside allowed registry policy (${redactUrl(entry.resolved)})`;
    }
  }
  return null;
}

function buildFinding(ruleId, entry, details) {
  const rule = RULES[ruleId];
  return {
    ruleId: rule.id,
    severity: rule.severity,
    title: rule.title,
    message: details.message,
    hint: details.hint,
    ecosystem: entry.ecosystem,
    file: details.file,
    packageName: entry.name,
    fromVersion: details.fromVersion ?? null,
    toVersion: details.toVersion ?? entry.version,
    location: entry.location ?? null,
    resolved: redactUrl(entry.resolved),
  };
}

function checkUvArtifactTamper(oldEntry, newEntry) {
  const oldMap = oldEntry.artifactHashes;
  const newMap = newEntry.artifactHashes;
  if (!oldMap || !newMap) return null;
  for (const [artifact, newHash] of Object.entries(newMap)) {
    if (Object.hasOwn(oldMap, artifact) && oldMap[artifact] !== newHash) {
      return artifact;
    }
  }
  return null;
}

function getAllowedHosts(ecosystem, extraAllowed = []) {
  const set = new Set(DEFAULT_ALLOWED_HOSTS[ecosystem] ?? []);
  for (const host of extraAllowed) {
    if (host && typeof host === 'string') set.add(host.toLowerCase().trim());
  }
  return set;
}

function registryHintFor(ecosystem) {
  if (ecosystem === 'cargo') {
    return 'Confirm this registry change is intentional and not caused by an unexpected .cargo/config.toml source replacement or alternate registry.';
  }
  if (ecosystem === 'uv' || ecosystem === 'poetry') {
    return 'Confirm this registry change is intentional and not caused by an unexpected index URL in pyproject.toml/uv.toml or dependency confusion.';
  }
  if (ecosystem === 'go') {
    return 'Confirm this module origin change is intentional and verify GOPROXY and GOSUMDB settings.';
  }
  return 'Confirm this registry change is intentional and not caused by a stray .npmrc or dependency confusion.';
}

function checkSingleEntryRisks(entry, file, allowedHosts, fromVersion = null, mode = 'audit', policy = {}) {
  const findings = [];
  if (entry.hasInstallScript) {
    findings.push(
      buildFinding('PRL002', entry, {
        file,
        fromVersion,
        message: `${entry.name}@${entry.version} enables install/build script execution.`,
        hint: 'Inspect the package lifecycle scripts before merging, or block scripts with --ignore-scripts if unused.',
      })
    );
  }
  if (hasEmbeddedCredential(entry.resolved)) {
    findings.push(
      buildFinding('PRL011', entry, {
        file,
        fromVersion,
        message: `${entry.name}@${entry.version} contains embedded credentials or token query parameters in its resolved URL.`,
        hint: 'Remove credentials from the lockfile, rotate the leaked token, and configure registry auth via environment variables.',
      })
    );
  }
  const sourceProblem = isInsecureOrNonRegistrySource(entry, allowedHosts, policy);
  if (sourceProblem) {
    findings.push(
      buildFinding('PRL004', entry, {
        file,
        fromVersion,
        message: `${entry.name}@${entry.version} ${sourceProblem}.`,
        hint: 'Use HTTPS and a trusted registry source, or explicitly allowlist the host in .prlockrc.json.',
      })
    );
  }
  if (entry.isGit && !entry.isPinnedGit) {
    findings.push(
      buildFinding('PRL010', entry, {
        file,
        fromVersion,
        message: `${entry.name}@${entry.version} points to a mutable git ref instead of a pinned commit SHA.`,
        hint: 'Pin git dependencies to a full commit SHA to prevent silent upstream mutations.',
      })
    );
  }
  // In npm audit mode, skip entries that omit both `resolved` and `integrity` (common in vendored/bundled-adjacent lockfiles like npm/cli);
  // diff mode still flags newly added unhashed entries and PRL005 catches stripped hashes.
  const skipNpmUnresolvedAudit =
    mode === 'audit' && entry.ecosystem === 'npm' && entry.resolved === null;
  if (!entry.isLocal && !entry.isGit && !entry.inBundle && !skipNpmUnresolvedAudit && !entry.integrity) {
    findings.push(
      buildFinding('PRL008', entry, {
        file,
        fromVersion,
        message: `${entry.name}@${entry.version} has no cryptographic integrity hash or checksum.`,
        hint: 'Regenerate the lockfile with your package manager so downloads are hash-verified.',
      })
    );
  }
  return findings;
}

function checkTransitionRisks(oldEntry, newEntry, file, allowedHosts, policy = {}) {
  const findings = [];
  const sameVersion = oldEntry.version === newEntry.version;

  // PRL001: Same-version integrity change
  if (sameVersion) {
    if ((newEntry.ecosystem === 'uv' || newEntry.ecosystem === 'poetry' || newEntry.ecosystem === 'go') && oldEntry.artifactHashes && newEntry.artifactHashes) {
      const tampered = checkUvArtifactTamper(oldEntry, newEntry);
      if (tampered) {
        findings.push(
          buildFinding('PRL001', newEntry, {
            file,
            fromVersion: oldEntry.version,
            message: `${newEntry.name}@${newEntry.version} changed hash for existing artifact "${tampered}".`,
            hint: 'Verify whether the package was republished or compromised; do not merge blindly.',
          })
        );
      }
    } else if (oldEntry.integrity && newEntry.integrity && oldEntry.integrity !== newEntry.integrity) {
      findings.push(
        buildFinding('PRL001', newEntry, {
          file,
          fromVersion: oldEntry.version,
          message: `${newEntry.name}@${newEntry.version} kept the same version but its integrity hash changed.`,
          hint: 'Verify the tarball against the official registry; same-version hash changes signal republishing or tampering.',
        })
      );
    }
  }

  // PRL002: Install script newly enabled
  if (!oldEntry.hasInstallScript && newEntry.hasInstallScript) {
    findings.push(
      buildFinding('PRL002', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name} (${oldEntry.version} -> ${newEntry.version}) newly enabled install/build scripts.`,
        hint: 'Review the added preinstall/install/postinstall scripts in the new version before merging.',
      })
    );
  }

  // PRL003: Host/registry change
  if (oldEntry.host && newEntry.host && oldEntry.host !== newEntry.host) {
    findings.push(
      buildFinding('PRL003', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name} switched source host from "${oldEntry.host}" to "${newEntry.host}".`,
        hint: registryHintFor(newEntry.ecosystem),
      })
    );
  } else if (oldEntry.sourceType !== newEntry.sourceType && (oldEntry.isGit !== newEntry.isGit || oldEntry.isLocal !== newEntry.isLocal)) {
    findings.push(
      buildFinding('PRL003', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name} changed source type from "${oldEntry.sourceType}" to "${newEntry.sourceType}".`,
        hint: 'Confirm the package source change is intentional before merging.',
      })
    );
  }

  // PRL004: Insecure/non-registry source newly introduced or changed
  const newSourceProblem = isInsecureOrNonRegistrySource(newEntry, allowedHosts, policy);
  const oldSourceProblem = isInsecureOrNonRegistrySource(oldEntry, allowedHosts, policy);
  if (newSourceProblem && newSourceProblem !== oldSourceProblem) {
    findings.push(
      buildFinding('PRL004', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name}@${newEntry.version} ${newSourceProblem}.`,
        hint: 'Use HTTPS and a trusted registry source, or explicitly allowlist the host in .prlockrc.json.',
      })
    );
  }

  // PRL005: Integrity dropped or weakened
  if (oldEntry.integrity && !newEntry.integrity && !newEntry.isLocal && !newEntry.isGit && !newEntry.inBundle) {
    findings.push(
      buildFinding('PRL005', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name} (${oldEntry.version} -> ${newEntry.version}) removed its integrity hash.`,
        hint: 'Investigate why checksum verification disappeared and regenerate the lockfile cleanly.',
      })
    );
  } else if (oldEntry.integrityAlgo && newEntry.integrityAlgo) {
    const oldStrength = HASH_STRENGTH[oldEntry.integrityAlgo] ?? 0;
    const newStrength = HASH_STRENGTH[newEntry.integrityAlgo] ?? 0;
    if (oldStrength > 0 && newStrength > 0 && newStrength < oldStrength) {
      findings.push(
        buildFinding('PRL005', newEntry, {
          file,
          fromVersion: oldEntry.version,
          message: `${newEntry.name} (${oldEntry.version} -> ${newEntry.version}) weakened integrity hash from ${oldEntry.integrityAlgo} to ${newEntry.integrityAlgo}.`,
          hint: 'Prefer SHA-512 or SHA-256 integrity hashes from your official registry.',
        })
      );
    }
  }

  // PRL010: Git dep unpinned
  if (newEntry.isGit && !newEntry.isPinnedGit && (!oldEntry.isGit || oldEntry.isPinnedGit || oldEntry.resolved !== newEntry.resolved)) {
    findings.push(
      buildFinding('PRL010', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name}@${newEntry.version} points to an unpinned git ref.`,
        hint: 'Pin git dependencies to a full commit SHA.',
      })
    );
  }

  // PRL011: Embedded credentials newly introduced or changed
  if (hasEmbeddedCredential(newEntry.resolved) && (!hasEmbeddedCredential(oldEntry.resolved) || oldEntry.resolved !== newEntry.resolved)) {
    findings.push(
      buildFinding('PRL011', newEntry, {
        file,
        fromVersion: oldEntry.version,
        message: `${newEntry.name}@${newEntry.version} contains embedded credentials or token query parameters in its resolved URL.`,
        hint: 'Remove credentials from the lockfile, rotate the leaked token, and use environment-based auth.',
      })
    );
  }

  // PRL006 / PRL007: Downgrade or major bump
  if (!sameVersion) {
    const cmp = compareVersions(oldEntry.version, newEntry.version);
    if (cmp > 0) {
      findings.push(
        buildFinding('PRL006', newEntry, {
          file,
          fromVersion: oldEntry.version,
          message: `${newEntry.name} was downgraded from ${oldEntry.version} to ${newEntry.version}.`,
          hint: 'Confirm this downgrade was intentional and does not reintroduce a patched vulnerability.',
        })
      );
    } else if (cmp < 0 && classifyBump(oldEntry.version, newEntry.version) === 'major') {
      findings.push(
        buildFinding('PRL007', newEntry, {
          file,
          fromVersion: oldEntry.version,
          message: `${newEntry.name} jumped major version from ${oldEntry.version} to ${newEntry.version}.`,
          hint: 'Review the upstream changelog for breaking API or security behavior changes.',
        })
      );
    }
  }

  return findings;
}

/**
 * Filter findings by ignored rule IDs or package names.
 * @param {Array<any>} findings
 * @param {{ ignoreRules?: string[], ignorePackages?: string[] }} [options]
 */
export function filterFindings(findings, options = {}) {
  const ignoreRules = new Set((options.ignoreRules ?? []).map((r) => r.trim().toUpperCase()));
  const ignorePackages = new Set((options.ignorePackages ?? []).map((p) => p.trim()));
  return findings.filter(
    (f) => !ignoreRules.has(f.ruleId.toUpperCase()) && !ignorePackages.has(f.packageName)
  );
}

function summarize(findings, changes, unchanged) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (bySeverity[f.severity] !== undefined) bySeverity[f.severity]++;
  }
  const summary = {
    totalFindings: findings.length,
    bySeverity,
    added: 0,
    removed: 0,
    upgraded: 0,
    downgraded: 0,
    modified: 0,
    duplicateAdded: 0,
    unchanged,
  };
  for (const c of changes) {
    if (c.kind === 'added') summary.added++;
    else if (c.kind === 'removed') summary.removed++;
    else if (c.kind === 'upgraded') summary.upgraded++;
    else if (c.kind === 'downgraded') summary.downgraded++;
    else if (c.kind === 'modified') summary.modified++;
    else if (c.kind === 'duplicate-added') summary.duplicateAdded++;
  }
  return summary;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.ruleId !== b.ruleId) return a.ruleId.localeCompare(b.ruleId);
    return a.packageName.localeCompare(b.packageName);
  });
}

function groupByName(packages) {
  const map = new Map();
  for (const pkg of packages) {
    if (!map.has(pkg.name)) map.set(pkg.name, []);
    map.get(pkg.name).push(pkg);
  }
  return map;
}

function parsePolicy(options = {}) {
  return {
    strictRegistry: options.strictRegistry === true,
    blockGit: options.blockGit === true,
    blockLocal: options.blockLocal === true,
    allowedSchemes: Array.isArray(options.allowedSchemes) ? options.allowedSchemes : [],
  };
}

function matchPackagePattern(name, pattern) {
  const p = String(pattern ?? '').trim();
  if (!p) return false;
  if (p.endsWith('*')) {
    return name.startsWith(p.slice(0, -1));
  }
  return name === p;
}

function tokenizeSpdx(expr) {
  const tokens = [];
  const re = /\(|\)|\bAND\b|\bOR\b|[^\s()]+/gi;
  let m;
  while ((m = re.exec(expr)) !== null) {
    tokens.push(m[0]);
  }
  return tokens;
}

/**
 * Evaluate a simple SPDX license expression against a token predicate.
 * @param {string} expr
 * @param {(id: string) => boolean} leafFn
 * @returns {boolean}
 */
function evalSpdx(expr, leafFn) {
  const tokens = tokenizeSpdx(expr);
  if (tokens.length === 0) return true;
  let pos = 0;

  const parseOr = () => {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos].toUpperCase() === 'OR') {
      pos++;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };

  const parseAnd = () => {
    let left = parsePrimary();
    while (pos < tokens.length && tokens[pos].toUpperCase() === 'AND') {
      pos++;
      const right = parsePrimary();
      left = left && right;
    }
    return left;
  };

  const parsePrimary = () => {
    const tok = tokens[pos++];
    if (!tok) return true;
    if (tok === '(') {
      const val = parseOr();
      if (tokens[pos] === ')') pos++;
      return val;
    }
    return leafFn(tok.toUpperCase());
  };

  return parseOr();
}

/**
 * Evaluate deny-package and SPDX license policy gates (`PRL029` and `PRL019`).
 * @param {Array<any>} entries
 * @param {string} file
 * @param {{ denyPackages?: string[], denyLicenses?: string[], allowLicenses?: string[] }} [options]
 * @returns {Array<any>}
 */
export function checkPolicyRisks(entries, file, options = {}) {
  const findings = [];
  const denyPackages = (options.denyPackages ?? []).map((p) => String(p).trim()).filter(Boolean);
  const denyLicenses = new Set((options.denyLicenses ?? []).map((l) => String(l).trim().toUpperCase()).filter(Boolean));
  const allowLicenses = new Set((options.allowLicenses ?? []).map((l) => String(l).trim().toUpperCase()).filter(Boolean));

  if (denyPackages.length === 0 && denyLicenses.size === 0 && allowLicenses.size === 0) {
    return findings;
  }

  const emitted = new Set();
  for (const entry of entries) {
    if (denyPackages.length > 0 && denyPackages.some((pat) => matchPackagePattern(entry.name, pat))) {
      const key = `PRL029:${entry.name}@${entry.version}`;
      if (!emitted.has(key)) {
        emitted.add(key);
        findings.push(
          buildFinding('PRL029', entry, {
            file,
            message: `${entry.name}@${entry.version} is blocked by denyPackages policy.`,
            hint: 'Remove this dependency or update denyPackages in .prlockrc.json if explicitly approved.',
          })
        );
      }
    }

    if (entry.license && (denyLicenses.size > 0 || allowLicenses.size > 0)) {
      const lic = String(entry.license).trim();
      let violation = null;
      if (denyLicenses.size > 0) {
        // Dual-licensed `MIT OR GPL-3.0-only` only fails when NO branch is free of denied licenses
        const hasCleanOption = evalSpdx(lic, (id) => !denyLicenses.has(id));
        if (!hasCleanOption) {
          violation = `uses denied license "${lic}"`;
        }
      }
      if (!violation && allowLicenses.size > 0) {
        const isAllowed = evalSpdx(lic, (id) => allowLicenses.has(id));
        if (!isAllowed) {
          violation = `uses license "${lic}" outside allowLicenses policy`;
        }
      }
      if (violation) {
        const key = `PRL019:${entry.name}@${entry.version}`;
        if (!emitted.has(key)) {
          emitted.add(key);
          findings.push(
            buildFinding('PRL019', entry, {
              file,
              message: `${entry.name}@${entry.version} ${violation}.`,
              hint: 'Replace the dependency with a compatible license or obtain legal approval before allowlisting.',
            })
          );
        }
      }
    }
  }
  return findings;
}

/**
 * Append extra findings (OSV, behavior, typosquat, policy) to a report, re-filter, re-sort, and update summary.
 * @param {any} report
 * @param {Array<any>} extraFindings
 * @param {{ ignoreRules?: string[], ignorePackages?: string[] }} [options]
 */
export function mergeFindingsIntoReport(report, extraFindings, options = {}) {
  if (!extraFindings || extraFindings.length === 0) return report;
  const combined = sortFindings(filterFindings([...report.findings, ...extraFindings], options));
  return {
    ...report,
    findings: combined,
    summary: summarize(combined, report.changes ?? [], report.summary.unchanged),
  };
}

/**
 * Diff two parsed lockfiles and emit supply-chain risk findings.
 * @param {any} before
 * @param {any} after
 * @param {{ file?: string, allowedHosts?: string[], ignoreRules?: string[], ignorePackages?: string[], baseRef?: string | null, headRef?: string | null, strictRegistry?: boolean, blockGit?: boolean, blockLocal?: boolean, allowedSchemes?: string[] }} [options]
 */
export function diffLockfiles(before, after, options = {}) {
  const file = options.file ?? `${after.ecosystem}-lockfile`;
  const allowedHosts = getAllowedHosts(after.ecosystem, options.allowedHosts);
  const policy = parsePolicy(options);
  const oldGroups = groupByName(before.packages);
  const newGroups = groupByName(after.packages);
  const allNames = new Set([...oldGroups.keys(), ...newGroups.keys()]);

  const rawFindings = [];
  const changes = [];
  let unchanged = 0;

  for (const name of [...allNames].sort()) {
    const oldList = [...(oldGroups.get(name) ?? [])];
    const newList = [...(newGroups.get(name) ?? [])];

    // Brand-new package
    if (oldList.length === 0) {
      for (const entry of newList) {
        changes.push({
          kind: 'added',
          name,
          fromVersion: null,
          toVersion: entry.version,
          bump: null,
          location: entry.location,
        });
        rawFindings.push(...checkSingleEntryRisks(entry, file, allowedHosts, null, 'diff', policy));
      }
      continue;
    }

    // Removed package
    if (newList.length === 0) {
      for (const entry of oldList) {
        changes.push({
          kind: 'removed',
          name,
          fromVersion: entry.version,
          toVersion: null,
          bump: null,
          location: entry.location,
        });
      }
      continue;
    }

    // Pass 1: exact location + version matches
    const usedOld = new Set();
    const usedNew = new Set();
    for (let ni = 0; ni < newList.length; ni++) {
      const oi = oldList.findIndex(
        (o, idx) => !usedOld.has(idx) && o.location === newList[ni].location && o.version === newList[ni].version
      );
      if (oi >= 0) {
        usedOld.add(oi);
        usedNew.add(ni);
        const f = checkTransitionRisks(oldList[oi], newList[ni], file, allowedHosts, policy);
        if (f.length > 0) {
          changes.push({
            kind: 'modified',
            name,
            fromVersion: oldList[oi].version,
            toVersion: newList[ni].version,
            bump: null,
            location: newList[ni].location,
          });
          rawFindings.push(...f);
        } else {
          unchanged++;
        }
      }
    }

    // Pass 2: remaining exact version matches (handles hoisting/relocation without false positives)
    for (let ni = 0; ni < newList.length; ni++) {
      if (usedNew.has(ni)) continue;
      const oi = oldList.findIndex(
        (o, idx) => !usedOld.has(idx) && o.version === newList[ni].version
      );
      if (oi >= 0) {
        usedOld.add(oi);
        usedNew.add(ni);
        const f = checkTransitionRisks(oldList[oi], newList[ni], file, allowedHosts, policy);
        if (f.length > 0) {
          changes.push({
            kind: 'modified',
            name,
            fromVersion: oldList[oi].version,
            toVersion: newList[ni].version,
            bump: null,
            location: newList[ni].location,
          });
          rawFindings.push(...f);
        } else {
          unchanged++;
        }
      }
    }

    // Pass 3: pair remaining unmatched entries as upgrades/downgrades
    const remOld = oldList
      .filter((_, idx) => !usedOld.has(idx))
      .sort((a, b) => compareVersions(a.version, b.version));
    const remNew = newList
      .filter((_, idx) => !usedNew.has(idx))
      .sort((a, b) => compareVersions(a.version, b.version));

    const pairs = Math.min(remOld.length, remNew.length);
    for (let i = 0; i < pairs; i++) {
      const o = remOld[i];
      const n = remNew[i];
      const cmp = compareVersions(o.version, n.version);
      changes.push({
        kind: cmp > 0 ? 'downgraded' : 'upgraded',
        name,
        fromVersion: o.version,
        toVersion: n.version,
        bump: cmp < 0 ? classifyBump(o.version, n.version) : null,
        location: n.location,
      });
      rawFindings.push(...checkTransitionRisks(o, n, file, allowedHosts, policy));
    }

    // Extra added versions for an existing package -> duplicate version notice
    for (let i = pairs; i < remNew.length; i++) {
      const n = remNew[i];
      changes.push({
        kind: 'duplicate-added',
        name,
        fromVersion: null,
        toVersion: n.version,
        bump: null,
        location: n.location,
      });
      rawFindings.push(
        buildFinding('PRL009', n, {
          file,
          message: `${n.name}@${n.version} adds another version alongside existing entries.`,
          hint: 'Deduplicate versions if possible to reduce bundle size and supply-chain surface.',
        })
      );
      rawFindings.push(...checkSingleEntryRisks(n, file, allowedHosts, null, 'diff', policy));
    }

    // Extra removed versions
    for (let i = pairs; i < remOld.length; i++) {
      const o = remOld[i];
      changes.push({
        kind: 'removed',
        name,
        fromVersion: o.version,
        toVersion: null,
        bump: null,
        location: o.location,
      });
    }
  }

  const findings = sortFindings(filterFindings(rawFindings, options));
  return {
    schemaVersion: 1,
    mode: 'diff',
    file,
    ecosystem: after.ecosystem,
    baseRef: options.baseRef ?? null,
    headRef: options.headRef ?? null,
    summary: summarize(findings, changes, unchanged),
    findings,
    changes,
  };
}

/**
 * Audit a single lockfile snapshot (baseline health check, no git diff required).
 * @param {any} lockfile
 * @param {{ file?: string, allowedHosts?: string[], ignoreRules?: string[], ignorePackages?: string[], strictRegistry?: boolean, blockGit?: boolean, blockLocal?: boolean, allowedSchemes?: string[] }} [options]
 */
export function auditLockfile(lockfile, options = {}) {
  const file = options.file ?? `${lockfile.ecosystem}-lockfile`;
  const allowedHosts = getAllowedHosts(lockfile.ecosystem, options.allowedHosts);
  const policy = parsePolicy(options);
  const rawFindings = [];
  const seenVersions = new Map();
  const sampleEntryByName = new Map();

  for (const entry of lockfile.packages) {
    rawFindings.push(...checkSingleEntryRisks(entry, file, allowedHosts, null, 'audit', policy));
    if (!seenVersions.has(entry.name)) {
      seenVersions.set(entry.name, new Set());
      sampleEntryByName.set(entry.name, entry);
    }
    seenVersions.get(entry.name).add(entry.version);
  }

  // Emit at most one PRL009 finding per package in audit mode (instead of N-1 duplicates)
  for (const [name, set] of seenVersions.entries()) {
    if (set.size > 1) {
      rawFindings.push(
        buildFinding('PRL009', sampleEntryByName.get(name), {
          file,
          message: `${name} has multiple versions locked (${[...set].join(', ')}).`,
          hint: 'Consider deduplicating dependencies to shrink attack surface.',
        })
      );
    }
  }

  const findings = sortFindings(filterFindings(rawFindings, options));
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: lockfile.ecosystem,
    summary: summarize(findings, [], lockfile.packages.length),
    findings,
    changes: [],
  };
}

/**
 * @param {Array<any>} reports
 * @param {'critical' | 'high' | 'medium' | 'low' | 'none'} failOn
 * @returns {boolean}
 */
export function shouldFail(reports, failOn) {
  if (!failOn || failOn === 'none') return false;
  const threshold = SEVERITY_ORDER[failOn];
  if (!threshold) return false;
  return reports.some((r) =>
    r.findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= threshold)
  );
}
