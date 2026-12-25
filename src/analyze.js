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
  cargo: ['crates.io', 'index.crates.io', 'static.crates.io'],
  uv: ['pypi.org', 'files.pythonhosted.org'],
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

function isInsecureOrNonRegistrySource(entry, allowedHosts) {
  if (!entry.resolved) return null;
  const body = entry.resolved.replace(/^(git|registry|sparse)\+/i, '');
  if (entry.isLocal) {
    // Workspace root/member entries are normal in Cargo.lock (no source) and uv.lock (virtual/editable)
    if (entry.ecosystem === 'cargo') return null;
    if (entry.ecosystem === 'uv' && /^(virtual|editable):/i.test(body)) return null;
    return `uses local filesystem source (${entry.resolved})`;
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
  if (ecosystem === 'uv') {
    return 'Confirm this registry change is intentional and not caused by an unexpected index URL in pyproject.toml/uv.toml or dependency confusion.';
  }
  return 'Confirm this registry change is intentional and not caused by a stray .npmrc or dependency confusion.';
}

function checkSingleEntryRisks(entry, file, allowedHosts, fromVersion = null, mode = 'audit') {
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
  const sourceProblem = isInsecureOrNonRegistrySource(entry, allowedHosts);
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

function checkTransitionRisks(oldEntry, newEntry, file, allowedHosts) {
  const findings = [];
  const sameVersion = oldEntry.version === newEntry.version;

  // PRL001: Same-version integrity change
  if (sameVersion) {
    if (newEntry.ecosystem === 'uv' && oldEntry.artifactHashes && newEntry.artifactHashes) {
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
  const newSourceProblem = isInsecureOrNonRegistrySource(newEntry, allowedHosts);
  const oldSourceProblem = isInsecureOrNonRegistrySource(oldEntry, allowedHosts);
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

/**
 * Diff two parsed lockfiles and emit supply-chain risk findings.
 * @param {any} before
 * @param {any} after
 * @param {{ file?: string, allowedHosts?: string[], ignoreRules?: string[], ignorePackages?: string[], baseRef?: string | null, headRef?: string | null }} [options]
 */
export function diffLockfiles(before, after, options = {}) {
  const file = options.file ?? `${after.ecosystem}-lockfile`;
  const allowedHosts = getAllowedHosts(after.ecosystem, options.allowedHosts);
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
        rawFindings.push(...checkSingleEntryRisks(entry, file, allowedHosts, null, 'diff'));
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
        const f = checkTransitionRisks(oldList[oi], newList[ni], file, allowedHosts);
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
        const f = checkTransitionRisks(oldList[oi], newList[ni], file, allowedHosts);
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
      rawFindings.push(...checkTransitionRisks(o, n, file, allowedHosts));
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
      rawFindings.push(...checkSingleEntryRisks(n, file, allowedHosts, null, 'diff'));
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
 * @param {{ file?: string, allowedHosts?: string[], ignoreRules?: string[], ignorePackages?: string[] }} [options]
 */
export function auditLockfile(lockfile, options = {}) {
  const file = options.file ?? `${lockfile.ecosystem}-lockfile`;
  const allowedHosts = getAllowedHosts(lockfile.ecosystem, options.allowedHosts);
  const rawFindings = [];
  const seenVersions = new Map();

  for (const entry of lockfile.packages) {
    rawFindings.push(...checkSingleEntryRisks(entry, file, allowedHosts));
    if (!seenVersions.has(entry.name)) seenVersions.set(entry.name, new Set());
    const set = seenVersions.get(entry.name);
    if (set.size > 0 && !set.has(entry.version)) {
      rawFindings.push(
        buildFinding('PRL009', entry, {
          file,
          message: `${entry.name} has multiple versions locked (${[...set, entry.version].join(', ')}).`,
          hint: 'Consider deduplicating dependencies to shrink attack surface.',
        })
      );
    }
    set.add(entry.version);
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
