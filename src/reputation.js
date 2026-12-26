import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './analyze.js';

const MS_PER_DAY = 24 * 60 * 60 * 1000;

async function fetchJson(url, retries = 1) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
      if ((res.status === 429 || res.status >= 500) && attempt < retries) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        continue;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} for ${url}`);
      }
      return await res.json();
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        continue;
      }
    }
  }
  throw lastErr;
}

async function runPool(items, concurrency, worker) {
  let idx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const cur = idx++;
      await worker(items[cur]);
    }
  });
  await Promise.all(runners);
}

function daysSince(isoDate, nowMs) {
  if (!isoDate) return null;
  const ms = Date.parse(isoDate);
  if (!Number.isFinite(ms)) return null;
  return (nowMs - ms) / MS_PER_DAY;
}

/**
 * Load offline reputation snapshot JSON (keyed by `${ecosystem}:${name}` or `name`).
 * @param {string} filePath
 * @returns {Record<string, any>}
 */
export function loadReputationFile(filePath) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Reputation file not found: ${filePath}`);
  }
  const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Reputation file must be a JSON object: ${filePath}`);
  }
  return parsed;
}

/**
 * Fetch public registry reputation metadata for npm/yarn/pnpm, uv/poetry, and cargo packages.
 * Opt-in only (zero network calls unless explicitly invoked).
 * @param {Array<any>} entries
 * @returns {Promise<Map<string, any>>}
 */
export async function fetchReputationOnline(entries, options = {}) {
  const maxPackages = options.maxPackages ?? 100;
  const out = new Map();
  const unique = new Map();
  for (const e of entries) {
    if (e.isLocal || e.isGit) continue;
    if (!['npm', 'pnpm', 'yarn', 'uv', 'poetry', 'cargo'].includes(e.ecosystem)) continue;
    const key = `${e.ecosystem}:${e.name}@${e.version}`;
    if (!unique.has(key)) unique.set(key, e);
    if (unique.size >= maxPackages) break;
  }

  const nowMs = Date.now();
  await runPool([...unique.values()], 6, async (entry) => {
    const key = `${entry.ecosystem}:${entry.name}@${entry.version}`;
    try {
      if (entry.ecosystem === 'npm' || entry.ecosystem === 'pnpm' || entry.ecosystem === 'yarn') {
        const data = await fetchJson(`https://registry.npmjs.org/${encodeURIComponent(entry.name)}`);
        const time = data.time ?? {};
        const created = time.created ?? null;
        const versionTime = time[entry.version] ?? null;
        const recent7d = Object.entries(time).filter(([k, v]) => {
          if (k === 'created' || k === 'modified') return false;
          const d = daysSince(v, nowMs);
          return d !== null && d >= 0 && d <= 7;
        }).length;
        const verMeta = data.versions?.[entry.version] ?? {};
        out.set(key, {
          createdAt: created,
          versionPublishedAt: versionTime,
          ageDays: daysSince(created, nowMs),
          versionAgeDays: daysSince(versionTime, nowMs),
          recentReleases7d: recent7d,
          hasRepository: Boolean(data.repository || verMeta.repository || data.homepage),
          deprecated: Boolean(verMeta.deprecated),
          yanked: false,
          maintainers: Array.isArray(data.maintainers) ? data.maintainers.map((m) => m.name || m.email).filter(Boolean) : [],
        });
      } else if (entry.ecosystem === 'uv' || entry.ecosystem === 'poetry') {
        const data = await fetchJson(`https://pypi.org/pypi/${encodeURIComponent(entry.name)}/json`);
        const info = data.info ?? {};
        const releases = data.releases ?? {};
        const curFiles = Array.isArray(releases[entry.version]) ? releases[entry.version] : [];
        const versionTime = curFiles[0]?.upload_time_iso_8601 ?? null;
        let earliest = null;
        let recent7d = 0;
        for (const files of Object.values(releases)) {
          if (!Array.isArray(files) || files.length === 0) continue;
          const t = files[0]?.upload_time_iso_8601;
          if (!t) continue;
          if (!earliest || t < earliest) earliest = t;
          const d = daysSince(t, nowMs);
          if (d !== null && d >= 0 && d <= 7) recent7d++;
        }
        out.set(key, {
          createdAt: earliest,
          versionPublishedAt: versionTime,
          ageDays: daysSince(earliest, nowMs),
          versionAgeDays: daysSince(versionTime, nowMs),
          recentReleases7d: recent7d,
          hasRepository: Boolean(info.home_page || info.project_url || (info.project_urls && Object.keys(info.project_urls).length > 0)),
          deprecated: false,
          yanked: curFiles.length > 0 && curFiles.every((f) => f.yanked === true),
          maintainers: info.author ? [info.author] : [],
        });
      } else if (entry.ecosystem === 'cargo') {
        const data = await fetchJson(`https://crates.io/api/v1/crates/${encodeURIComponent(entry.name)}`);
        const crate = data.crate ?? {};
        const versions = Array.isArray(data.versions) ? data.versions : [];
        const verObj = versions.find((v) => v.num === entry.version);
        const recent7d = versions.filter((v) => {
          const d = daysSince(v.created_at, nowMs);
          return d !== null && d >= 0 && d <= 7;
        }).length;
        out.set(key, {
          createdAt: crate.created_at ?? null,
          versionPublishedAt: verObj?.created_at ?? null,
          ageDays: daysSince(crate.created_at, nowMs),
          versionAgeDays: daysSince(verObj?.created_at, nowMs),
          recentReleases7d: recent7d,
          hasRepository: Boolean(crate.repository || crate.homepage),
          deprecated: false,
          yanked: Boolean(verObj?.yanked),
          maintainers: [],
        });
      }
    } catch {
      // Skip private or unreachable packages silently
    }
  });
  return out;
}

/**
 * Evaluate reputation metadata (from live registry or offline snapshot) into PRL034 / PRL035 findings.
 * @param {Array<any>} entries
 * @param {Map<string, any> | Record<string, any>} repData
 * @param {string} file
 * @returns {Array<any>}
 */
export function evaluateReputation(entries, repData, file) {
  const findings = [];
  const emitted = new Set();
  const getMeta = (entry) => {
    const fullKey = `${entry.ecosystem}:${entry.name}@${entry.version}`;
    if (repData instanceof Map) return repData.get(fullKey) ?? repData.get(`${entry.ecosystem}:${entry.name}`) ?? null;
    return repData[fullKey] ?? repData[`${entry.ecosystem}:${entry.name}`] ?? repData[entry.name] ?? null;
  };

  for (const entry of entries) {
    const meta = getMeta(entry);
    if (!meta) continue;
    const baseKey = `${entry.name}@${entry.version}`;

    const lowRepReasons = [];
    if (meta.yanked) lowRepReasons.push('version is yanked');
    if (meta.deprecated) lowRepReasons.push('version is deprecated');
    if (meta.ageDays != null && meta.ageDays >= 0 && meta.ageDays < 14) {
      lowRepReasons.push(`newly created package (${Math.floor(meta.ageDays)} days old)`);
    }
    if (meta.hasRepository === false) {
      lowRepReasons.push('missing source repository/homepage metadata');
    }

    if (lowRepReasons.length > 0 && !emitted.has(`PRL034:${baseKey}`)) {
      emitted.add(`PRL034:${baseKey}`);
      const rule = RULES.PRL034;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        message: `${entry.name}@${entry.version} reputation warning: ${lowRepReasons.join(', ')}.`,
        hint: 'Confirm this package is authentic and actively maintained before trusting it.',
        ecosystem: entry.ecosystem,
        file,
        packageName: entry.name,
        fromVersion: null,
        toVersion: entry.version,
        location: entry.location ?? null,
        resolved: null,
      });
    }

    const anomalyReasons = [];
    if (meta.maintainerChanged) {
      anomalyReasons.push('maintainer ownership changed');
    }
    if (meta.recentReleases7d != null && meta.recentReleases7d >= 10) {
      anomalyReasons.push(`unusual publish spike (${meta.recentReleases7d} releases in 7 days)`);
    }

    if (anomalyReasons.length > 0 && !emitted.has(`PRL035:${baseKey}`)) {
      emitted.add(`PRL035:${baseKey}`);
      const rule = RULES.PRL035;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        message: `${entry.name}@${entry.version} publish/ownership anomaly: ${anomalyReasons.join(', ')}.`,
        hint: 'Check release notes and maintainer history for signs of account takeover or spam publishing.',
        ecosystem: entry.ecosystem,
        file,
        packageName: entry.name,
        fromVersion: null,
        toVersion: entry.version,
        location: entry.location ?? null,
        resolved: null,
      });
    }
  }
  return findings;
}
