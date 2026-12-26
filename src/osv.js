import fs from 'node:fs';
import path from 'node:path';
import { compareVersions, RULES, SEVERITY_ORDER } from './analyze.js';

const OSV_API_BASE = 'https://api.osv.dev/v1';
const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const FIRST_EPSS_URL = 'https://api.first.org/data/v1/epss';

const OSV_ECOSYSTEM_MAP = Object.freeze({
  npm: 'npm',
  pnpm: 'npm',
  yarn: 'npm',
  cargo: 'crates.io',
  uv: 'PyPI',
  poetry: 'PyPI',
  go: 'Go',
});

/**
 * Map a prlock ecosystem name to the OSV ecosystem identifier.
 * @param {string} ecosystem
 * @returns {string | null}
 */
export function toOsvEcosystem(ecosystem) {
  return OSV_ECOSYSTEM_MAP[ecosystem] ?? null;
}

function normalizePkgName(name, osvEco) {
  if (!name) return '';
  if (osvEco === 'PyPI') {
    return name.toLowerCase().replace(/[-_.]+/g, '-');
  }
  return name.toLowerCase();
}

function isMalwareAdvisory(vuln) {
  if (typeof vuln.id === 'string' && vuln.id.startsWith('MAL-')) return true;
  if (Array.isArray(vuln.aliases) && vuln.aliases.some((a) => typeof a === 'string' && a.startsWith('MAL-'))) {
    return true;
  }
  return false;
}

function severityFromString(raw) {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'HIGH') return 'high';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium';
  if (s === 'LOW') return 'low';
  return null;
}

function severityFromScore(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return null;
  if (n >= 9.0) return 'critical';
  if (n >= 7.0) return 'high';
  if (n >= 4.0) return 'medium';
  if (n >= 0) return 'low';
  return null;
}

function inferSeverity(vuln, isMalware) {
  if (isMalware) return 'critical';
  const dbSev = severityFromString(vuln.database_specific?.severity);
  if (dbSev) return dbSev;
  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      if (s && s.score != null) {
        const direct = severityFromScore(s.score);
        if (direct) return direct;
      }
    }
  }
  if (Array.isArray(vuln.affected)) {
    for (const a of vuln.affected) {
      const affSev = severityFromString(a?.ecosystem_specific?.severity ?? a?.database_specific?.severity);
      if (affSev) return affSev;
    }
  }
  return 'high';
}

function extractCveIds(vuln) {
  const ids = new Set();
  if (typeof vuln.id === 'string' && /^CVE-\d{4}-\d+$/i.test(vuln.id)) {
    ids.add(vuln.id.toUpperCase());
  }
  if (Array.isArray(vuln.aliases)) {
    for (const alias of vuln.aliases) {
      if (typeof alias === 'string' && /^CVE-\d{4}-\d+$/i.test(alias)) {
        ids.add(alias.toUpperCase());
      }
    }
  }
  return [...ids];
}

function extractFixedVersion(vuln, pkgName, osvEco) {
  if (!Array.isArray(vuln.affected)) return null;
  const targetName = normalizePkgName(pkgName, osvEco);
  for (const aff of vuln.affected) {
    if (!aff?.package) continue;
    if (String(aff.package.ecosystem ?? '').toLowerCase() !== osvEco.toLowerCase()) continue;
    if (normalizePkgName(aff.package.name, osvEco) !== targetName) continue;
    if (!Array.isArray(aff.ranges)) continue;
    for (const range of aff.ranges) {
      if (!Array.isArray(range.events)) continue;
      for (const ev of range.events) {
        if (ev && typeof ev.fixed === 'string' && ev.fixed) return ev.fixed;
      }
    }
  }
  return null;
}

/**
 * Evaluate whether a package version falls inside an OSV range object.
 * @param {string} version
 * @param {any} range
 * @returns {boolean}
 */
function matchesOsvRange(version, range) {
  if (!range || !Array.isArray(range.events)) return false;
  if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') return false;
  let introduced = null;
  let matched = false;
  for (const ev of range.events) {
    if (!ev || typeof ev !== 'object') continue;
    if (typeof ev.introduced === 'string') {
      introduced = ev.introduced;
      if (introduced === '0' || compareVersions(version, introduced) >= 0) {
        matched = true;
      }
    } else if (typeof ev.fixed === 'string' && introduced !== null) {
      if (compareVersions(version, ev.fixed) < 0 && (introduced === '0' || compareVersions(version, introduced) >= 0)) {
        return true;
      }
      matched = false;
      introduced = null;
    } else if (typeof ev.last_affected === 'string' && introduced !== null) {
      if (compareVersions(version, ev.last_affected) <= 0 && (introduced === '0' || compareVersions(version, introduced) >= 0)) {
        return true;
      }
      matched = false;
      introduced = null;
    }
  }
  return matched;
}

/**
 * Check if a local OSV advisory record affects the given package version.
 * @param {any} vuln
 * @param {string} osvEco
 * @param {string} pkgName
 * @param {string} version
 * @returns {boolean}
 */
export function vulnAffectsPackage(vuln, osvEco, pkgName, version) {
  if (!vuln || !Array.isArray(vuln.affected)) return false;
  const targetEco = osvEco.toLowerCase();
  const targetName = normalizePkgName(pkgName, osvEco);
  for (const aff of vuln.affected) {
    if (!aff?.package) continue;
    if (String(aff.package.ecosystem ?? '').toLowerCase() !== targetEco) continue;
    if (normalizePkgName(aff.package.name, osvEco) !== targetName) continue;
    if (Array.isArray(aff.versions) && aff.versions.includes(version)) {
      return true;
    }
    if (Array.isArray(aff.ranges)) {
      for (const range of aff.ranges) {
        if (matchesOsvRange(version, range)) return true;
      }
    }
  }
  return false;
}

/**
 * Load OSV advisories from a local JSON file (array, `{ vulns: [...] }`, or single advisory)
 * or recursively from a directory of `*.json` advisory files.
 * @param {string} dbPath
 * @returns {Array<any>}
 */
export function loadOsvDatabase(dbPath) {
  const resolved = path.resolve(dbPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`OSV database path not found: ${dbPath}`);
  }
  const stat = fs.statSync(resolved);
  const records = [];

  const collectFromJson = (raw, source) => {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Invalid JSON in OSV database file "${source}": ${err.message}`);
    }
    if (Array.isArray(parsed)) {
      records.push(...parsed);
    } else if (parsed && Array.isArray(parsed.vulns)) {
      records.push(...parsed.vulns);
    } else if (parsed && typeof parsed === 'object' && parsed.id) {
      records.push(parsed);
    }
  };

  if (stat.isFile()) {
    collectFromJson(fs.readFileSync(resolved, 'utf8'), dbPath);
    return records;
  }

  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile() && ent.name.endsWith('.json')) {
        collectFromJson(fs.readFileSync(full, 'utf8'), full);
      }
    }
  };
  walk(resolved);
  return records;
}

/**
 * Load CISA KEV catalog CVE IDs from a local JSON file.
 * Accepts official CISA JSON `{ vulnerabilities: [{ cveID }] }`, `{ kev: [...] }`, or string array.
 * @param {string} filePath
 * @returns {Set<string>}
 */
export function loadKevFile(filePath) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`KEV file not found: ${filePath}`);
  }
  const data = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  const set = new Set();
  if (Array.isArray(data)) {
    for (const item of data) {
      if (typeof item === 'string') set.add(item.toUpperCase());
      else if (item?.cveID) set.add(String(item.cveID).toUpperCase());
      else if (item?.cve) set.add(String(item.cve).toUpperCase());
    }
  } else if (data && Array.isArray(data.vulnerabilities)) {
    for (const v of data.vulnerabilities) {
      if (v?.cveID) set.add(String(v.cveID).toUpperCase());
    }
  } else if (data && Array.isArray(data.kev)) {
    for (const id of data.kev) set.add(String(id).toUpperCase());
  }
  return set;
}

/**
 * Load FIRST EPSS scores from a local CSV or JSON file.
 * @param {string} filePath
 * @returns {Map<string, { epss: number, percentile: number | null }>}
 */
export function loadEpssFile(filePath) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`EPSS file not found: ${filePath}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8').trim();
  const map = new Map();
  if (raw.startsWith('{') || raw.startsWith('[')) {
    const parsed = JSON.parse(raw);
    const items = Array.isArray(parsed) ? parsed : Array.isArray(parsed.data) ? parsed.data : null;
    if (items) {
      for (const item of items) {
        if (item?.cve && item.epss != null) {
          map.set(String(item.cve).toUpperCase(), {
            epss: Number(item.epss),
            percentile: item.percentile != null ? Number(item.percentile) : null,
          });
        }
      }
    } else if (parsed && typeof parsed === 'object') {
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'number') map.set(k.toUpperCase(), { epss: v, percentile: null });
        else if (v && typeof v === 'object' && v.epss != null) {
          map.set(k.toUpperCase(), {
            epss: Number(v.epss),
            percentile: v.percentile != null ? Number(v.percentile) : null,
          });
        }
      }
    }
    return map;
  }

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || /^cve,/i.test(trimmed)) continue;
    const [cve, epss, percentile] = trimmed.split(',');
    if (cve && epss != null && Number.isFinite(Number(epss))) {
      map.set(cve.trim().toUpperCase(), {
        epss: Number(epss),
        percentile: percentile != null && Number.isFinite(Number(percentile)) ? Number(percentile) : null,
      });
    }
  }
  return map;
}

async function fetchJson(url, options = {}, retries = 2, timeoutMs = 25000) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        ...options,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if ((res.status === 429 || res.status >= 500) && attempt < retries) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1) * (attempt + 1)));
        continue;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} from ${url}`);
      }
      return await res.json();
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1) * (attempt + 1)));
        continue;
      }
    }
  }
  throw lastErr;
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) {
      const cur = idx++;
      results[cur] = await worker(items[cur], cur);
    }
  });
  await Promise.all(runners);
  return results;
}

/**
 * Query live OSV.dev API for a deduplicated list of package entries.
 * @param {Array<any>} entries
 * @param {{ fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<Map<string, Array<any>>>} Map of `${ecosystem}:${name}@${version}` -> advisories[]
 */
export async function queryOsvOnline(entries) {
  const unique = new Map();
  for (const entry of entries) {
    if (entry.isLocal) continue;
    const osvEco = entry.osvEcosystem ?? toOsvEcosystem(entry.ecosystem);
    if (!osvEco || !entry.name || !entry.version) continue;
    const key = `${entry.ecosystem}:${entry.name}@${entry.version}`;
    if (!unique.has(key)) {
      unique.set(key, { key, entry, osvEco });
    }
  }

  const list = [...unique.values()];
  const matchesByKey = new Map();
  const vulnIds = new Set();
  const BATCH_SIZE = 200;

  let succeededBatches = 0;
  let lastBatchErr = null;
  for (let i = 0; i < list.length; i += BATCH_SIZE) {
    const chunk = list.slice(i, i + BATCH_SIZE);
    const body = {
      queries: chunk.map(({ entry, osvEco }) => ({
        version: entry.version,
        package: { name: entry.name, ecosystem: osvEco },
      })),
    };
    let data;
    try {
      data = await fetchJson(`${OSV_API_BASE}/querybatch`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      succeededBatches++;
    } catch (err) {
      lastBatchErr = err;
      continue;
    }
    const results = Array.isArray(data?.results) ? data.results : [];
    for (let j = 0; j < chunk.length; j++) {
      const vulns = Array.isArray(results[j]?.vulns) ? results[j].vulns : [];
      if (vulns.length > 0) {
        const ids = vulns.map((v) => v.id).filter(Boolean);
        matchesByKey.set(chunk[j].key, ids);
        for (const id of ids) vulnIds.add(id);
      }
    }
  }
  if (list.length > 0 && succeededBatches === 0 && lastBatchErr) {
    throw lastBatchErr;
  }

  const vulnDetails = new Map();
  if (vulnIds.size > 0) {
    await runWithConcurrency([...vulnIds], 8, async (id) => {
      try {
        const detail = await fetchJson(`${OSV_API_BASE}/vulns/${encodeURIComponent(id)}`);
        vulnDetails.set(id, detail);
      } catch {
        vulnDetails.set(id, { id, summary: 'Advisory details unavailable' });
      }
    });
  }

  const out = new Map();
  for (const [key, ids] of matchesByKey.entries()) {
    out.set(
      key,
      ids.map((id) => vulnDetails.get(id)).filter(Boolean)
    );
  }
  return out;
}

/**
 * Scan package entries against an offline list of OSV advisory records.
 * @param {Array<any>} entries
 * @param {Array<any>} dbRecords
 * @returns {Map<string, Array<any>>}
 */
export function queryOsvOffline(entries, dbRecords) {
  const out = new Map();
  const seen = new Set();
  for (const entry of entries) {
    if (entry.isLocal) continue;
    const osvEco = entry.osvEcosystem ?? toOsvEcosystem(entry.ecosystem);
    if (!osvEco) continue;
    const key = `${entry.ecosystem}:${entry.name}@${entry.version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const hits = [];
    for (const vuln of dbRecords) {
      if (vulnAffectsPackage(vuln, osvEco, entry.name, entry.version)) {
        hits.push(vuln);
      }
    }
    if (hits.length > 0) out.set(key, hits);
  }
  return out;
}

/**
 * Fetch live CISA KEV catalog CVE IDs.
 * @returns {Promise<Set<string>>}
 */
export async function fetchKevOnline() {
  try {
    const data = await fetchJson(CISA_KEV_URL, {}, 2, 20000);
    const set = new Set();
    if (Array.isArray(data?.vulnerabilities)) {
      for (const v of data.vulnerabilities) {
        if (v?.cveID) set.add(String(v.cveID).toUpperCase());
      }
    }
    return set;
  } catch (err) {
    process.stderr.write(`prlock warning: CISA KEV enrichment skipped (${err.message}).\n`);
    return new Set();
  }
}

/**
 * Fetch live FIRST EPSS scores for a list of CVE IDs.
 * @param {string[]} cveIds
 * @returns {Promise<Map<string, { epss: number, percentile: number | null }>>}
 */
export async function fetchEpssOnline(cveIds) {
  const map = new Map();
  const unique = [...new Set(cveIds.map((c) => c.toUpperCase()))];
  const CHUNK = 100;
  for (let i = 0; i < unique.length; i += CHUNK) {
    const batch = unique.slice(i, i + CHUNK);
    const url = `${FIRST_EPSS_URL}?cve=${encodeURIComponent(batch.join(','))}`;
    try {
      const data = await fetchJson(url, {}, 2, 20000);
      if (Array.isArray(data?.data)) {
        for (const item of data.data) {
          if (item?.cve && item.epss != null) {
            map.set(String(item.cve).toUpperCase(), {
              epss: Number(item.epss),
              percentile: item.percentile != null ? Number(item.percentile) : null,
            });
          }
        }
      }
    } catch (err) {
      process.stderr.write(`prlock warning: EPSS enrichment batch skipped (${err.message}).\n`);
    }
  }
  return map;
}

/**
 * Convert OSV matches + optional KEV/EPSS enrichment into prlock findings & SBOM vuln entries.
 * @param {Array<any>} entries
 * @param {Map<string, Array<any>>} matches
 * @param {{ file: string, kevSet?: Set<string>, epssMap?: Map<string, { epss: number, percentile: number | null }> }} options
 * @returns {{ findings: Array<any>, vulnerabilities: Array<any> }}
 */
export function buildOsvFindings(entries, matches, options) {
  const { file, kevSet = null, epssMap = null } = options;
  const findings = [];
  const vulnerabilities = [];
  const emitted = new Set();

  for (const entry of entries) {
    const key = `${entry.ecosystem}:${entry.name}@${entry.version}`;
    const vulns = matches.get(key);
    if (!vulns || vulns.length === 0) continue;
    const osvEco = entry.osvEcosystem ?? toOsvEcosystem(entry.ecosystem) ?? entry.ecosystem;

    for (const vuln of vulns) {
      const dedupeKey = `${entry.name}@${entry.version}:${vuln.id}`;
      if (emitted.has(dedupeKey)) continue;
      emitted.add(dedupeKey);

      const malware = isMalwareAdvisory(vuln);
      let severity = inferSeverity(vuln, malware);
      const cves = extractCveIds(vuln);
      const inKev = kevSet ? cves.some((c) => kevSet.has(c)) : false;
      if (inKev && SEVERITY_ORDER[severity] < SEVERITY_ORDER.critical) {
        severity = 'critical';
      }

      let bestEpss = null;
      if (epssMap) {
        for (const cve of cves) {
          const score = epssMap.get(cve);
          if (score && (!bestEpss || score.epss > bestEpss.epss)) {
            bestEpss = { cve, ...score };
          }
        }
      }

      const fixed = extractFixedVersion(vuln, entry.name, osvEco);
      const ruleId = malware ? 'PRL012' : 'PRL013';
      const rule = RULES[ruleId];
      const summary = vuln.summary ? String(vuln.summary).trim() : malware ? 'Malicious package advisory' : 'Known vulnerability';
      const tags = [];
      if (cves.length > 0) tags.push(cves.join(', '));
      if (inKev) tags.push('CISA KEV');
      if (bestEpss) tags.push(`EPSS ${(bestEpss.epss * 100).toFixed(1)}%`);
      const tagStr = tags.length > 0 ? ` [${tags.join(' | ')}]` : '';

      findings.push({
        ruleId,
        severity,
        title: rule.title,
        message: `${entry.name}@${entry.version} matches ${vuln.id}${tagStr}: ${summary}`,
        hint: malware
          ? 'Remove this package immediately, rotate exposed credentials, and audit machines/CI runners where it was installed.'
          : fixed
            ? `Upgrade ${entry.name} to >= ${fixed} to resolve ${vuln.id}.`
            : `Review advisory ${vuln.id} and consider upgrading or replacing ${entry.name}.`,
        ecosystem: entry.ecosystem,
        file,
        packageName: entry.name,
        fromVersion: null,
        toVersion: entry.version,
        location: entry.location ?? null,
        resolved: null,
        advisoryId: vuln.id,
        aliases: Array.isArray(vuln.aliases) ? vuln.aliases : [],
        cves,
        kev: inKev,
        epss: bestEpss ? bestEpss.epss : null,
        epssPercentile: bestEpss ? bestEpss.percentile : null,
        fixedVersion: fixed,
      });

      vulnerabilities.push({
        id: vuln.id,
        aliases: Array.isArray(vuln.aliases) ? vuln.aliases : [],
        cves,
        severity,
        malware,
        summary,
        fixedVersion: fixed,
        kev: inKev,
        epss: bestEpss ? bestEpss.epss : null,
        epssPercentile: bestEpss ? bestEpss.percentile : null,
        ecosystem: entry.ecosystem,
        packageName: entry.name,
        version: entry.version,
      });
    }
  }

  return { findings, vulnerabilities };
}
