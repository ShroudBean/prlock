import crypto from 'node:crypto';

const SRI_ALGO_MAP = Object.freeze({
  sha512: 'SHA-512',
  sha384: 'SHA-384',
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
});

/**
 * Build a Package URL (purl) for a lockfile entry.
 * @param {any} entry
 * @returns {string}
 */
export function buildPurl(entry) {
  const ver = encodeURIComponent(entry.version ?? '0.0.0');
  if (entry.ecosystem === 'npm' || entry.ecosystem === 'pnpm' || entry.ecosystem === 'yarn') {
    if (entry.name.startsWith('@') && entry.name.includes('/')) {
      const [scope, pkg] = entry.name.split('/', 2);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${ver}`;
    }
    return `pkg:npm/${encodeURIComponent(entry.name)}@${ver}`;
  }
  if (entry.ecosystem === 'cargo') {
    return `pkg:cargo/${encodeURIComponent(entry.name)}@${ver}`;
  }
  if (entry.ecosystem === 'uv' || entry.ecosystem === 'poetry') {
    const norm = String(entry.name).toLowerCase().replace(/[-_.]+/g, '-');
    return `pkg:pypi/${encodeURIComponent(norm)}@${ver}`;
  }
  if (entry.ecosystem === 'go') {
    return `pkg:golang/${entry.name}@${ver}`;
  }
  if (entry.ecosystem === 'alpine') {
    const distro = entry.osRelease ? `?distro=alpine-${encodeURIComponent(entry.osRelease)}` : '';
    return `pkg:apk/alpine/${encodeURIComponent(entry.name)}@${ver}${distro}`;
  }
  if (entry.ecosystem === 'debian' || entry.ecosystem === 'ubuntu') {
    const distro = entry.osRelease ? `?distro=${entry.ecosystem}-${encodeURIComponent(entry.osRelease)}` : '';
    return `pkg:deb/${entry.ecosystem}/${encodeURIComponent(entry.name)}@${ver}${distro}`;
  }
  return `pkg:generic/${encodeURIComponent(entry.name)}@${ver}`;
}

function toCycloneDxHash(integrity) {
  if (!integrity || typeof integrity !== 'string') return null;
  const trimmed = integrity.trim();
  const sri = trimmed.match(/^(sha512|sha384|sha256|sha1|md5)-(.+)$/i);
  if (sri) {
    const alg = SRI_ALGO_MAP[sri[1].toLowerCase()];
    const raw = sri[2];
    const isHex = /^[0-9a-f]+$/i.test(raw);
    const hex = isHex ? raw.toLowerCase() : Buffer.from(raw, 'base64').toString('hex');
    if (alg && hex) return { alg, content: hex };
  }
  const uv = trimmed.match(/^(sha512|sha384|sha256|sha1|md5):([0-9a-f]+)$/i);
  if (uv) {
    const alg = SRI_ALGO_MAP[uv[1].toLowerCase()];
    if (alg) return { alg, content: uv[2].toLowerCase() };
  }
  const goHash = trimmed.match(/^h1:(.+)$/i);
  if (goHash) {
    const hex = Buffer.from(goHash[1], 'base64').toString('hex');
    if (hex) return { alg: 'SHA-256', content: hex };
  }
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    return { alg: 'SHA-256', content: trimmed.toLowerCase() };
  }
  return null;
}

/**
 * Generate a CycloneDX 1.5 JSON SBOM string from lockfile packages and optional vulnerability data.
 * @param {Array<{ packages: Array<any>, vulnerabilities?: Array<any> }>} inputs
 * @param {{ version?: string }} [options]
 * @returns {string}
 */
export function buildCycloneDxSbom(inputs, options = {}) {
  const version = options.version ?? '0.2.0';
  const componentsByPurl = new Map();
  const vulnerabilities = [];
  const vulnSeen = new Set();

  for (const input of inputs) {
    for (const pkg of input.packages ?? []) {
      const purl = buildPurl(pkg);
      if (componentsByPurl.has(purl)) continue;
      const hash = toCycloneDxHash(pkg.integrity);
      const comp = {
        type: 'library',
        'bom-ref': purl,
        name: pkg.name,
        version: pkg.version,
        purl,
        scope: pkg.optional ? 'optional' : 'required',
      };
      if (pkg.license) {
        comp.licenses = [{ expression: pkg.license }];
      }
      if (hash) {
        comp.hashes = [hash];
      }
      componentsByPurl.set(purl, comp);
    }

    for (const v of input.vulnerabilities ?? []) {
      const purl = buildPurl({
        ecosystem: v.ecosystem,
        name: v.packageName,
        version: v.version,
      });
      const key = `${v.id}:${purl}`;
      if (vulnSeen.has(key)) continue;
      vulnSeen.add(key);

      const ratings = [
        {
          severity: v.severity ?? 'unknown',
          method: 'other',
        },
      ];
      const properties = [];
      if (v.malware) properties.push({ name: 'prlock:malware', value: 'true' });
      if (v.kev) properties.push({ name: 'prlock:cisa-kev', value: 'true' });
      if (v.epss != null) properties.push({ name: 'prlock:epss', value: String(v.epss) });
      if (v.epssPercentile != null) {
        properties.push({ name: 'prlock:epss-percentile', value: String(v.epssPercentile) });
      }
      if (v.fixedVersion) {
        properties.push({ name: 'prlock:fixed-version', value: v.fixedVersion });
      }

      const vulnObj = {
        id: v.id,
        source: { name: 'OSV', url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}` },
        ratings,
        description: v.summary ?? '',
        affects: [{ ref: purl }],
      };
      if (properties.length > 0) vulnObj.properties = properties;
      vulnerabilities.push(vulnObj);
    }
  }

  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'prlock',
            version,
          },
        ],
      },
    },
    components: [...componentsByPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl)),
  };

  if (vulnerabilities.length > 0) {
    bom.vulnerabilities = vulnerabilities;
  }

  return JSON.stringify(bom, null, 2);
}
