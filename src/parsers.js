import path from 'node:path';

export const LOCKFILE_PATTERNS = Object.freeze([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'Cargo.lock',
  'uv.lock',
]);

const DEFAULT_HOSTS = Object.freeze({
  npm: 'registry.npmjs.org',
  pnpm: 'registry.npmjs.org',
  cargo: 'crates.io',
  uv: 'pypi.org',
});

const SHA1_40_RE = /^[0-9a-f]{40}$/i;
const SHA256_64_RE = /^[0-9a-f]{64}$/i;

/**
 * @param {string} filePath
 * @returns {'npm' | 'pnpm' | 'cargo' | 'uv' | null}
 */
export function detectEcosystem(filePath) {
  const base = path.basename(filePath);
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return 'npm';
  if (base === 'pnpm-lock.yaml') return 'pnpm';
  if (base === 'Cargo.lock') return 'cargo';
  if (base === 'uv.lock') return 'uv';
  if (/(^|[-_.])(package-lock|npm-shrinkwrap)([-_.].*)?\.json$/i.test(base)) return 'npm';
  if (/(^|[-_.])pnpm-lock([-_.].*)?\.ya?ml$/i.test(base)) return 'pnpm';
  if (/(^|[-_.])Cargo([-_.].*)?\.lock$/i.test(base)) return 'cargo';
  if (/(^|[-_.])uv([-_.].*)?\.lock$/i.test(base)) return 'uv';
  return null;
}

/**
 * Extract hash algorithm prefix from SRI, uv hash, or raw hex checksum.
 * @param {string | null | undefined} integrity
 * @returns {string | null}
 */
function detectIntegrityAlgo(integrity) {
  if (!integrity || typeof integrity !== 'string') return null;
  const trimmed = integrity.trim();
  const sriMatch = trimmed.match(/^(sha512|sha384|sha256|sha1|md5)[-:]/i);
  if (sriMatch) return sriMatch[1].toLowerCase();
  if (SHA256_64_RE.test(trimmed)) return 'sha256';
  if (SHA1_40_RE.test(trimmed)) return 'sha1';
  return 'unknown';
}

/**
 * @param {string | null | undefined} rawUrl
 * @returns {string | null}
 */
function extractHost(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const cleaned = rawUrl
    .replace(/^(git|registry|sparse)\+/i, '')
    .replace(/^ssh:\/\/([^@/:]+)@([^/:]+):([^/])/, 'ssh://$1@$2/$3')
    .replace(/^git@([^:]+):/, 'ssh://git@$1/');
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol === 'file:') return null;
    return parsed.hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

/**
 * @param {string | null | undefined} resolved
 * @param {string} ecosystem
 * @returns {{ sourceType: 'registry' | 'git' | 'tarball' | 'local' | 'unknown', isLocal: boolean, isGit: boolean, isPinnedGit: boolean, host: string | null }}
 */
function classifySource(resolved, ecosystem) {
  if (!resolved) {
    return {
      sourceType: 'registry',
      isLocal: false,
      isGit: false,
      isPinnedGit: false,
      host: DEFAULT_HOSTS[ecosystem] ?? null,
    };
  }

  const trimmed = resolved.trim();
  if (/^(file:|link:|workspace:|portal:|path:|directory:|virtual:|editable:)/i.test(trimmed)) {
    return { sourceType: 'local', isLocal: true, isGit: false, isPinnedGit: false, host: null };
  }

  if (/^(git\+|git:|ssh:\/\/git@|git@|github:|gitlab:|bitbucket:)/i.test(trimmed)) {
    const hashIdx = trimmed.indexOf('#');
    const fragment = hashIdx >= 0 ? trimmed.slice(hashIdx + 1).trim() : '';
    const revMatch = trimmed.match(/[?&]rev=([0-9a-f]{40}|[0-9a-f]{64})(?:&|#|$)/i);
    const isPinnedGit = SHA1_40_RE.test(fragment) || SHA256_64_RE.test(fragment) || Boolean(revMatch);
    return {
      sourceType: 'git',
      isLocal: false,
      isGit: true,
      isPinnedGit,
      host: extractHost(trimmed) ?? (trimmed.startsWith('github:') ? 'github.com' : trimmed.startsWith('gitlab:') ? 'gitlab.com' : trimmed.startsWith('bitbucket:') ? 'bitbucket.org' : null),
    };
  }

  const host = extractHost(trimmed);
  if (/^(registry|sparse)\+/i.test(trimmed)) {
    const isCrates =
      host === 'github.com' && trimmed.includes('rust-lang/crates.io-index')
        ? true
        : host === 'index.crates.io';
    return {
      sourceType: 'registry',
      isLocal: false,
      isGit: false,
      isPinnedGit: false,
      host: isCrates ? 'crates.io' : host,
    };
  }

  if (/^https?:\/\//i.test(trimmed)) {
    const knownRegistryHosts = new Set([
      'registry.npmjs.org',
      'registry.yarnpkg.com',
      'npm.pkg.github.com',
      'pypi.org',
      'files.pythonhosted.org',
      'crates.io',
      'index.crates.io',
      'static.crates.io',
    ]);
    const isRegistry = host !== null && knownRegistryHosts.has(host);
    // Normalize files.pythonhosted.org back to pypi.org so wheel CDN URLs match registry metadata
    const normalizedHost = host === 'files.pythonhosted.org' ? 'pypi.org' : host;
    return {
      sourceType: isRegistry ? 'registry' : 'tarball',
      isLocal: false,
      isGit: false,
      isPinnedGit: false,
      host: normalizedHost,
    };
  }

  return { sourceType: 'unknown', isLocal: false, isGit: false, isPinnedGit: false, host };
}

/**
 * Extract logical npm package name from a lockfile v2/v3 packages key.
 * @param {string} key
 * @returns {string}
 */
function npmNameFromKey(key) {
  const marker = 'node_modules/';
  const idx = key.lastIndexOf(marker);
  return idx >= 0 ? key.slice(idx + marker.length) : key;
}

/**
 * @param {string} content
 */
function parseNpmLockfile(content) {
  let json;
  try {
    json = JSON.parse(content);
  } catch (err) {
    throw new Error(`Invalid package-lock.json: ${err.message}`);
  }
  if (!json || typeof json !== 'object') {
    throw new Error('Invalid package-lock.json: root must be a JSON object');
  }

  const lockfileVersion = json.lockfileVersion != null ? String(json.lockfileVersion) : null;
  const packages = [];

  if (json.packages && typeof json.packages === 'object') {
    for (const [key, entry] of Object.entries(json.packages)) {
      if (key === '' || !entry || typeof entry !== 'object') continue;
      if (entry.link === true) continue;
      // Workspace package entries in lockfile v2/v3 do not live under node_modules/
      if (!key.includes('node_modules/')) continue;
      const name = typeof entry.name === 'string' && entry.name ? entry.name : npmNameFromKey(key);
      if (!name) continue;
      const resolved = typeof entry.resolved === 'string' ? entry.resolved : null;
      const integrity = typeof entry.integrity === 'string' ? entry.integrity : null;
      const cls = classifySource(resolved, 'npm');
      packages.push({
        ecosystem: 'npm',
        name,
        version: typeof entry.version === 'string' ? entry.version : '0.0.0',
        resolved,
        integrity,
        integrityAlgo: detectIntegrityAlgo(integrity),
        hasInstallScript: entry.hasInstallScript === true,
        inBundle: entry.inBundle === true,
        license: typeof entry.license === 'string' && entry.license.trim() ? entry.license.trim() : null,
        dev: entry.dev === true,
        optional: entry.optional === true,
        location: key,
        ...cls,
      });
    }
    return { ecosystem: 'npm', lockfileVersion, packages };
  }

  // Fallback for lockfileVersion 1
  if (json.dependencies && typeof json.dependencies === 'object') {
    const walk = (deps, prefix) => {
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry || typeof entry !== 'object') continue;
        const location = prefix ? `${prefix}/node_modules/${name}` : `node_modules/${name}`;
        const resolved = typeof entry.resolved === 'string' ? entry.resolved : null;
        const integrity = typeof entry.integrity === 'string' ? entry.integrity : null;
        const cls = classifySource(resolved, 'npm');
        packages.push({
          ecosystem: 'npm',
          name,
          version: typeof entry.version === 'string' ? entry.version : '0.0.0',
          resolved,
          integrity,
          integrityAlgo: detectIntegrityAlgo(integrity),
          hasInstallScript: entry.hasInstallScript === true,
          inBundle: entry.inBundle === true,
          dev: entry.dev === true,
          optional: entry.optional === true,
          location,
          ...cls,
        });
        if (entry.dependencies && typeof entry.dependencies === 'object') {
          walk(entry.dependencies, location);
        }
      }
    };
    walk(json.dependencies, '');
  }

  return { ecosystem: 'npm', lockfileVersion, packages };
}

/**
 * Strip surrounding single or double YAML quotes.
 * @param {string} raw
 * @returns {string}
 */
function unquoteYaml(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  return s;
}

/**
 * Strip trailing YAML comments outside quotes.
 * @param {string} line
 * @returns {string}
 */
function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = true;
    else if (ch === '#' && !inSingle && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Parse a pnpm package key (supports v6 `/foo@1.2.3(...)` and v9 `foo@1.2.3`).
 * @param {string} rawKey
 * @returns {{ name: string, version: string, specifier: string }}
 */
function parsePnpmPackageKey(rawKey) {
  let key = unquoteYaml(rawKey).trim();
  if (key.startsWith('/')) key = key.slice(1);
  // Strip peer dependency suffix e.g. "(react@18.2.0)"
  const parenIdx = key.indexOf('(');
  if (parenIdx > 0) key = key.slice(0, parenIdx);

  // Scoped package starts with '@'
  const searchFrom = key.startsWith('@') ? key.indexOf('/') + 1 : 0;
  const atIdx = searchFrom > 0 ? key.indexOf('@', searchFrom) : key.indexOf('@');
  if (atIdx <= 0) {
    return { name: key, version: '0.0.0', specifier: '' };
  }
  const name = key.slice(0, atIdx);
  const rest = key.slice(atIdx + 1);
  // v6 sometimes encodes "1.2.3_peer@..."
  const underscoreIdx = rest.indexOf('_');
  const version = underscoreIdx > 0 && /^\d/.test(rest) ? rest.slice(0, underscoreIdx) : rest;
  return { name, version, specifier: rest };
}

/**
 * Split a YAML mapping line into key and value on the first colon outside quotes.
 * @param {string} trimmed
 * @returns {[string, string] | null}
 */
function splitYamlEntry(trimmed) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = true;
    else if (ch === ':' && !inSingle) {
      const next = trimmed[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        return [trimmed.slice(0, i).trim(), trimmed.slice(i + 1).trim()];
      }
    }
  }
  return null;
}

/**
 * Parse inline YAML flow map `{integrity: sha512-..., tarball: https://...}`.
 * @param {string} flow
 * @returns {Record<string, string>}
 */
function parseYamlFlowMap(flow) {
  const result = {};
  const inner = flow.trim().replace(/^\{/, '').replace(/\}$/, '');
  let token = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  const parts = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inDouble) {
      token += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = true;
    if (ch === ',' && !inSingle) {
      parts.push(token);
      token = '';
    } else {
      token += ch;
    }
  }
  if (token.trim()) parts.push(token);
  for (const part of parts) {
    const entry = splitYamlEntry(part.trim());
    if (entry) {
      result[unquoteYaml(entry[0])] = unquoteYaml(entry[1]);
    }
  }
  return result;
}

/**
 * Remove trailing commas outside JSON string literals (used by pnpm v12+/lockfile v13).
 * @param {string} raw
 * @returns {string}
 */
function stripJsonTrailingCommas(raw) {
  let out = '';
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < raw.length && /\s/.test(raw[j])) j++;
      if (raw[j] === '}' || raw[j] === ']') continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Parse a pnpm lockfile v13 JSON-with-trailing-commas document.
 * @param {string} doc
 * @param {Map<string, any>} byKey
 * @param {Map<string, boolean>} buildFlags
 * @returns {string | null}
 */
function normalizePnpmBuildKey(rawKey) {
  let k = unquoteYaml(rawKey).trim();
  if (k.startsWith('/')) k = k.slice(1);
  const parenIdx = k.indexOf('(');
  return parenIdx > 0 ? k.slice(0, parenIdx) : k;
}

function mergePnpmPackage(byKey, parsed) {
  const existing = byKey.get(parsed.rawKey);
  if (!existing) {
    byKey.set(parsed.rawKey, parsed);
    return;
  }
  byKey.set(parsed.rawKey, {
    ...existing,
    version: existing.version && existing.version !== '0.0.0' ? existing.version : parsed.version,
    resolved: existing.resolved ?? parsed.resolved,
    integrity: existing.integrity ?? parsed.integrity,
    hasInstallScript: existing.hasInstallScript || parsed.hasInstallScript,
    hasPinnedCommit: existing.hasPinnedCommit || parsed.hasPinnedCommit,
    dev: existing.dev && parsed.dev,
    optional: existing.optional && parsed.optional,
  });
}

function parsePnpmJsonDoc(doc, byKey, buildFlags) {
  const json = JSON.parse(stripJsonTrailingCommas(doc));
  const lockfileVersion = json?.lockfileVersion != null ? String(json.lockfileVersion) : null;
  if (json?.snapshots && typeof json.snapshots === 'object' && !Array.isArray(json.snapshots)) {
    for (const [k, snap] of Object.entries(json.snapshots)) {
      if (snap && (snap.requiresBuild === true || snap.hasInstallScript === true)) {
        buildFlags.add(normalizePnpmBuildKey(k));
      }
    }
  }
  if (json?.packages && typeof json.packages === 'object') {
    for (const [rawKey, entry] of Object.entries(json.packages)) {
      if (!entry || typeof entry !== 'object') continue;
      const { name, version, specifier } = parsePnpmPackageKey(rawKey);
      const res = entry.resolution && typeof entry.resolution === 'object' ? entry.resolution : {};
      let resolved = null;
      if (typeof res.tarball === 'string') resolved = res.tarball;
      else if (typeof res.directory === 'string') resolved = `file:${res.directory}`;
      else if (typeof res.repo === 'string') {
        resolved = `git+${res.repo}${res.commit ? `#${res.commit}` : ''}`;
      } else if (typeof res.commit === 'string') {
        resolved = `git+unknown#${res.commit}`;
      } else if (res.type === 'directory') {
        resolved = 'file:.';
      }
      const integrity =
        typeof entry.integrity === 'string'
          ? entry.integrity
          : typeof res.integrity === 'string'
            ? res.integrity
            : null;
      const hasPinnedCommit =
        typeof res.commit === 'string' &&
        (SHA1_40_RE.test(res.commit) || SHA256_64_RE.test(res.commit));
      const snapBuild =
        Array.isArray(entry.snapshots) &&
        entry.snapshots.some((s) => s && (s.requiresBuild === true || s.hasInstallScript === true));
      mergePnpmPackage(byKey, {
        rawKey,
        name,
        version: typeof entry.version === 'string' && entry.version ? entry.version : version,
        specifier,
        resolved,
        integrity,
        hasInstallScript:
          entry.hasInstallScript === true || entry.requiresBuild === true || snapBuild,
        dev: entry.dev === true,
        optional: entry.optional === true,
        hasPinnedCommit,
      });
    }
  }
  return lockfileVersion;
}

/**
 * Parse a single YAML pnpm lockfile document into the shared maps.
 * @param {string} doc
 * @param {Map<string, any>} byKey
 * @param {Map<string, boolean>} buildFlags
 * @returns {string | null}
 */
function parsePnpmYamlDoc(doc, byKey, buildFlags) {
  const lines = doc.split('\n');
  let lockfileVersion = null;
  let section = null;
  let pkgIndent = -1;
  let current = null;
  let snapKey = null;
  let inResolution = false;
  let resolutionIndent = -1;
  let currentResFlow = '';
  let collectingFlow = false;

  const applyResolution = (pkg, res) => {
    if (res.integrity) pkg.integrity = res.integrity;
    if (res.tarball) pkg.resolved = res.tarball;
    if (res.directory) pkg.resolved = `file:${res.directory}`;
    if (res.repo && !pkg.resolved) {
      const ref = res.commit ? `#${res.commit}` : '';
      pkg.resolved = `git+${res.repo}${ref}`;
    } else if (res.commit && !pkg.resolved) {
      pkg.resolved = `git+unknown#${res.commit}`;
    }
    if (res.commit && (SHA1_40_RE.test(res.commit) || SHA256_64_RE.test(res.commit))) {
      pkg.hasPinnedCommit = true;
    }
    if (res.type === 'directory') pkg.resolved = pkg.resolved ?? 'file:.';
  };

  const finalizeCurrent = () => {
    if (!current || !current.name) {
      current = null;
      inResolution = false;
      resolutionIndent = -1;
      return;
    }
    if (collectingFlow && currentResFlow) {
      applyResolution(current, parseYamlFlowMap(currentResFlow));
      collectingFlow = false;
      currentResFlow = '';
    }
    mergePnpmPackage(byKey, current);
    current = null;
    inResolution = false;
    resolutionIndent = -1;
  };

  for (const rawLine of lines) {
    const line = stripYamlComment(rawLine);
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (indent === 0) {
      if (section === 'packages') finalizeCurrent();
      snapKey = null;
      const top = splitYamlEntry(trimmed);
      if (top) {
        const key = unquoteYaml(top[0]);
        if (key === 'lockfileVersion') {
          lockfileVersion = unquoteYaml(top[1]);
          section = null;
        } else if (key === 'packages' || key === 'snapshots') {
          section = key;
          pkgIndent = -1;
        } else {
          section = null;
        }
      } else {
        section = null;
      }
      continue;
    }

    if (section === 'packages') {
      if (collectingFlow) {
        currentResFlow += ` ${trimmed}`;
        if (trimmed.includes('}')) {
          applyResolution(current, parseYamlFlowMap(currentResFlow));
          collectingFlow = false;
          currentResFlow = '';
        }
        continue;
      }

      if (pkgIndent === -1) pkgIndent = indent;
      if (indent === pkgIndent) {
        finalizeCurrent();
        const entry = splitYamlEntry(trimmed);
        if (!entry) continue;
        const rawKey = unquoteYaml(entry[0]);
        const { name, version, specifier } = parsePnpmPackageKey(rawKey);
        current = {
          rawKey,
          name,
          version,
          specifier,
          resolved: null,
          integrity: null,
          hasInstallScript: false,
          dev: false,
          optional: false,
          hasPinnedCommit: false,
        };
        continue;
      }

      if (!current) continue;
      const entry = splitYamlEntry(trimmed);
      if (!entry) continue;
      const key = unquoteYaml(entry[0]);
      const val = entry[1];

      if (inResolution && indent > resolutionIndent) {
        const map = {};
        map[key] = unquoteYaml(val);
        applyResolution(current, map);
        continue;
      }
      inResolution = false;

      if (key === 'resolution') {
        if (val.startsWith('{')) {
          if (val.includes('}')) {
            applyResolution(current, parseYamlFlowMap(val));
          } else {
            collectingFlow = true;
            currentResFlow = val;
          }
        } else {
          inResolution = true;
          resolutionIndent = indent;
        }
      } else if (key === 'dev') {
        current.dev = unquoteYaml(val) === 'true';
      } else if (key === 'optional') {
        current.optional = unquoteYaml(val) === 'true';
      } else if (key === 'requiresBuild' || key === 'hasInstallScript') {
        current.hasInstallScript = unquoteYaml(val) === 'true';
      } else if (key === 'version' && unquoteYaml(val)) {
        current.version = unquoteYaml(val);
      }
    } else if (section === 'snapshots') {
      if (pkgIndent === -1) pkgIndent = indent;
      if (indent === pkgIndent) {
        const entry = splitYamlEntry(trimmed);
        snapKey = entry ? unquoteYaml(entry[0]) : null;
      } else if (snapKey) {
        const entry = splitYamlEntry(trimmed);
        if (entry && (entry[0] === 'requiresBuild' || entry[0] === 'hasInstallScript')) {
          if (unquoteYaml(entry[1]) === 'true') {
            buildFlags.add(normalizePnpmBuildKey(snapKey));
          }
        }
      }
    }
  }

  if (section === 'packages') finalizeCurrent();
  return lockfileVersion;
}

/**
 * Parse pnpm-lock.yaml (supports v6, v9, multi-document YAML, and v12+/lockfile v13 JSON docs).
 * @param {string} content
 */
function parsePnpmLockfile(content) {
  const normalized = content.replace(/\r\n/g, '\n');
  const docs = normalized
    .split(/^---\s*$/m)
    .map((d) => d.trim())
    .filter(Boolean);
  const byKey = new Map();
  const buildFlags = new Set();
  let lockfileVersion = null;

  for (const doc of docs) {
    const docVer = doc.startsWith('{')
      ? parsePnpmJsonDoc(doc, byKey, buildFlags)
      : parsePnpmYamlDoc(doc, byKey, buildFlags);
    if (docVer) lockfileVersion = docVer;
  }

  const packages = [];
  for (const pkg of byKey.values()) {
    let resolved = pkg.resolved;
    if (!resolved && /^(git\+|https?:\/\/|file:|link:)/i.test(pkg.specifier)) {
      resolved = pkg.specifier;
    }
    const cls = classifySource(resolved, 'pnpm');
    const isPinnedGit = cls.isGit ? cls.isPinnedGit || pkg.hasPinnedCommit : false;
    const snapFlag = buildFlags.has(normalizePnpmBuildKey(pkg.rawKey));
    packages.push({
      ecosystem: 'pnpm',
      name: pkg.name,
      version: pkg.version,
      resolved,
      integrity: pkg.integrity,
      integrityAlgo: detectIntegrityAlgo(pkg.integrity),
      hasInstallScript: pkg.hasInstallScript || Boolean(snapFlag),
      dev: pkg.dev,
      optional: pkg.optional,
      location: pkg.rawKey,
      ...cls,
      isPinnedGit,
    });
  }

  return { ecosystem: 'pnpm', lockfileVersion, packages };
}

/**
 * Strip TOML comments outside quoted strings.
 * @param {string} line
 * @returns {string}
 */
function stripTomlComment(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === '"') inDouble = !inSingle;
    else if (ch === "'") inSingle = !inSingle;
    else if (ch === '#' && !inSingle) return line.slice(0, i);
  }
  return line;
}

/**
 * Unquote a TOML basic or literal string.
 * @param {string} raw
 * @returns {string}
 */
function unquoteTomlString(raw) {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\n/g, '\n')
      .replace(/\\t/g, '\t')
      .replace(/\\\\/g, '\\');
  }
  if (s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Parse a simple TOML inline table `{ a = "1", b = "2" }`.
 * @param {string} raw
 * @returns {Record<string, string>}
 */
function parseTomlInlineTable(raw) {
  const out = {};
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return out;
  const inner = trimmed.slice(1, -1);
  let buf = '';
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;
  const parts = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inDouble) {
      buf += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === '"' && !inSingle) inDouble = true;
    else if (ch === "'") inSingle = !inSingle;
    else if (!inSingle) {
      if (ch === '{' || ch === '[') depth++;
      else if (ch === '}' || ch === ']') depth--;
      else if (ch === ',' && depth === 0) {
        parts.push(buf);
        buf = '';
        continue;
      }
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf);
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq > 0) {
      const k = unquoteTomlString(part.slice(0, eq).trim());
      const v = unquoteTomlString(part.slice(eq + 1).trim());
      out[k] = v;
    }
  }
  return out;
}

/**
 * Parse Cargo.lock or uv.lock `[[package]]` blocks cleanly without external deps.
 * @param {string} content
 * @returns {{ version: string | null, packages: Array<Record<string, any>> }}
 */
function parseTomlPackages(content) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  let version = null;
  const packages = [];
  let current = null;
  let inSubTable = false;
  let bracketDepth = 0;
  let arrayKey = null;
  let arrayBuf = '';

  const flushArray = () => {
    if (current && !inSubTable && arrayKey === 'wheels') {
      const tables = [];
      let depth = 0;
      let start = -1;
      let inDouble = false;
      let inSingle = false;
      let escaped = false;
      for (let i = 0; i < arrayBuf.length; i++) {
        const ch = arrayBuf[i];
        if (inDouble) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inDouble = false;
          continue;
        }
        if (ch === '"' && !inSingle) inDouble = true;
        else if (ch === "'") inSingle = !inSingle;
        else if (!inSingle) {
          if (ch === '{') {
            if (depth === 0) start = i;
            depth++;
          } else if (ch === '}') {
            depth--;
            if (depth === 0 && start >= 0) {
              tables.push(parseTomlInlineTable(arrayBuf.slice(start, i + 1)));
              start = -1;
            }
          }
        }
      }
      current.wheels = tables;
    }
    arrayKey = null;
    arrayBuf = '';
  };

  for (const rawLine of lines) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;

    if (arrayKey !== null) {
      arrayBuf += ` ${line}`;
      let inDouble = false;
      let inSingle = false;
      let escaped = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inDouble) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inDouble = false;
          continue;
        }
        if (ch === '"' && !inSingle) inDouble = true;
        else if (ch === "'") inSingle = !inSingle;
        else if (!inSingle) {
          if (ch === '[') bracketDepth++;
          else if (ch === ']') bracketDepth--;
        }
      }
      if (bracketDepth <= 0) {
        bracketDepth = 0;
        flushArray();
      }
      continue;
    }

    if (line === '[[package]]') {
      if (current) packages.push(current);
      current = {};
      inSubTable = false;
      continue;
    }
    if (line.startsWith('[')) {
      if (current && (line.startsWith('[package.') || line.startsWith('[[package.'))) {
        inSubTable = true;
      } else {
        if (current) {
          packages.push(current);
          current = null;
        }
        inSubTable = false;
      }
      continue;
    }

    if (inSubTable) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1).trim();

    if (!current) {
      if (key === 'version') version = unquoteTomlString(val);
      continue;
    }

    if (val.startsWith('[')) {
      let depth = 0;
      let inDouble = false;
      let inSingle = false;
      let escaped = false;
      for (let i = 0; i < val.length; i++) {
        const ch = val[i];
        if (inDouble) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inDouble = false;
          continue;
        }
        if (ch === '"' && !inSingle) inDouble = true;
        else if (ch === "'") inSingle = !inSingle;
        else if (!inSingle) {
          if (ch === '[') depth++;
          else if (ch === ']') depth--;
        }
      }
      if (depth > 0) {
        arrayKey = key;
        arrayBuf = val;
        bracketDepth = depth;
      } else if (key === 'wheels') {
        arrayKey = key;
        arrayBuf = val;
        flushArray();
      }
      continue;
    }

    if (val.startsWith('{')) {
      current[key] = parseTomlInlineTable(val);
    } else {
      current[key] = unquoteTomlString(val);
    }
  }

  if (current) packages.push(current);
  return { version, packages };
}

/**
 * @param {string} content
 */
function parseCargoLockfile(content) {
  const { version, packages: rawPackages } = parseTomlPackages(content);
  const packages = [];

  for (const pkg of rawPackages) {
    if (!pkg.name) continue;
    const pkgVersion = typeof pkg.version === 'string' ? pkg.version : '0.0.0';
    const rawSource = typeof pkg.source === 'string' ? pkg.source : null;
    const isLocal = rawSource === null;
    const resolved = rawSource ?? `path:${pkg.name}`;
    const cls = isLocal
      ? { sourceType: 'local', isLocal: true, isGit: false, isPinnedGit: false, host: null }
      : classifySource(resolved, 'cargo');
    const checksum = typeof pkg.checksum === 'string' ? pkg.checksum.trim() : null;
    const integrity = checksum
      ? SHA256_64_RE.test(checksum)
        ? `sha256-${checksum}`
        : checksum
      : null;

    packages.push({
      ecosystem: 'cargo',
      name: pkg.name,
      version: pkgVersion,
      resolved,
      integrity,
      integrityAlgo: detectIntegrityAlgo(integrity),
      hasInstallScript: false,
      dev: false,
      optional: false,
      location: `${pkg.name}@${pkgVersion}`,
      ...cls,
    });
  }

  return { ecosystem: 'cargo', lockfileVersion: version, packages };
}

/**
 * Normalize a uv.lock `source` inline table into a resolved URI string.
 * @param {Record<string, string> | string | undefined} src
 * @returns {string | null}
 */
function normalizeUvSource(src) {
  if (!src) return null;
  if (typeof src === 'string') return src;
  if (src.registry) return src.registry;
  if (src.git) return src.git.startsWith('git+') ? src.git : `git+${src.git}`;
  if (src.url) return src.url;
  if (src.virtual) return `virtual:${src.virtual}`;
  if (src.editable) return `editable:${src.editable}`;
  if (src.directory) return `directory:${src.directory}`;
  if (src.path) return `path:${src.path}`;
  return null;
}

/**
 * @param {string} content
 */
function parseUvLockfile(content) {
  const { version, packages: rawPackages } = parseTomlPackages(content);
  const packages = [];

  for (const pkg of rawPackages) {
    if (!pkg.name) continue;
    const pkgVersion = typeof pkg.version === 'string' ? pkg.version : '0.0.0';
    const resolved = normalizeUvSource(pkg.source);
    const cls = resolved
      ? classifySource(resolved, 'uv')
      : { sourceType: 'local', isLocal: true, isGit: false, isPinnedGit: false, host: null };

    /** @type {Record<string, string>} */
    const artifactHashes = {};
    if (pkg.sdist && typeof pkg.sdist === 'object' && pkg.sdist.hash) {
      const key = pkg.sdist.url ? path.posix.basename(pkg.sdist.url.split('?')[0]) : 'sdist';
      artifactHashes[key] = pkg.sdist.hash;
    }
    if (Array.isArray(pkg.wheels)) {
      for (const w of pkg.wheels) {
        if (w && w.hash) {
          const key = w.url ? path.posix.basename(w.url.split('?')[0]) : `wheel-${Object.keys(artifactHashes).length}`;
          artifactHashes[key] = w.hash;
        }
      }
    }

    const firstHash = Object.values(artifactHashes)[0] ?? null;
    const firstUrl =
      pkg.sdist?.url ?? (Array.isArray(pkg.wheels) && pkg.wheels[0]?.url ? pkg.wheels[0].url : null);
    // Keep the declared source URL when present (e.g. git/registry), fallback to artifact URL
    const effectiveResolved = resolved ?? firstUrl;
    const effectiveCls =
      !resolved && firstUrl ? classifySource(firstUrl, 'uv') : cls;

    packages.push({
      ecosystem: 'uv',
      name: pkg.name,
      version: pkgVersion,
      resolved: effectiveResolved,
      integrity: firstHash,
      integrityAlgo: detectIntegrityAlgo(firstHash),
      artifactHashes,
      hasInstallScript: false,
      dev: false,
      optional: false,
      location: `${pkg.name}@${pkgVersion}`,
      ...effectiveCls,
    });
  }

  return { ecosystem: 'uv', lockfileVersion: version, packages };
}

/**
 * Parse a lockfile by filename or ecosystem identifier.
 * @param {string} content
 * @param {string} filePathOrEcosystem
 */
export function parseLockfile(content, filePathOrEcosystem) {
  const known = ['npm', 'pnpm', 'cargo', 'uv'];
  const ecosystem = known.includes(filePathOrEcosystem)
    ? filePathOrEcosystem
    : detectEcosystem(filePathOrEcosystem);

  if (!ecosystem) {
    throw new Error(`Unsupported lockfile type: ${filePathOrEcosystem}`);
  }
  if (ecosystem === 'npm') return parseNpmLockfile(content);
  if (ecosystem === 'pnpm') return parsePnpmLockfile(content);
  if (ecosystem === 'cargo') return parseCargoLockfile(content);
  return parseUvLockfile(content);
}
