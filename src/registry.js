import { parseApkInstalled, parseDpkgStatus, parseTarEntries } from './image.js';

const MAX_IMAGE_BYTES = 120 * 1024 * 1024;

/**
 * Parse an OCI/Docker image reference like `alpine:3.20`, `library/nginx:1.27`, or `ghcr.io/org/app:v1`.
 * @param {string} rawRef
 * @returns {{ registry: string, repository: string, tag: string }}
 */
export function parseImageRef(rawRef) {
  const ref = String(rawRef ?? '').trim();
  if (!ref) throw new Error('Empty image reference');
  const digestIdx = ref.indexOf('@');
  const noDigest = digestIdx >= 0 ? ref.slice(0, digestIdx) : ref;
  const tag = digestIdx >= 0
    ? ref.slice(digestIdx + 1)
    : (() => {
        const lastColon = noDigest.lastIndexOf(':');
        const lastSlash = noDigest.lastIndexOf('/');
        return lastColon > lastSlash ? noDigest.slice(lastColon + 1) : 'latest';
      })();
  const namePart = digestIdx >= 0
    ? noDigest
    : (() => {
        const lastColon = noDigest.lastIndexOf(':');
        const lastSlash = noDigest.lastIndexOf('/');
        return lastColon > lastSlash ? noDigest.slice(0, lastColon) : noDigest;
      })();

  const parts = namePart.split('/');
  const hasRegistry = parts.length > 1 && (parts[0].includes('.') || parts[0].includes(':') || parts[0] === 'localhost');
  const registry = hasRegistry ? parts[0] : 'registry-1.docker.io';
  const rawRepo = hasRegistry ? parts.slice(1).join('/') : namePart;
  const repository = registry === 'registry-1.docker.io' && !rawRepo.includes('/') ? `library/${rawRepo}` : rawRepo;
  return { registry, repository, tag };
}

function parseWwwAuthenticate(header) {
  if (!header || !/^bearer\s+/i.test(header)) return null;
  const params = {};
  for (const m of header.matchAll(/([a-zA-Z]+)="([^"]*)"/g)) {
    params[m[1].toLowerCase()] = m[2];
  }
  return params.realm ? params : null;
}

function isRetryableStatus(status) {
  return status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
}

async function fetchWithRetry(url, init = {}, timeoutMs = 20000, retries = 2) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (isRetryableStatus(res.status) && attempt < retries) {
        await new Promise((r) => setTimeout(r, 500 * (attempt + 1) * (attempt + 1)));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 500 * (attempt + 1) * (attempt + 1)));
        continue;
      }
    }
  }
  throw lastErr;
}

async function registryFetch(url, headers = {}, tokenRef = { token: null }, timeoutMs = 20000) {
  const reqHeaders = { ...headers };
  if (tokenRef.token) reqHeaders.authorization = `Bearer ${tokenRef.token}`;
  let res = await fetchWithRetry(url, { headers: reqHeaders }, timeoutMs, 2);
  if (res.status === 401) {
    const auth = parseWwwAuthenticate(res.headers.get('www-authenticate'));
    if (auth) {
      const authUrl = new URL(auth.realm);
      if (auth.service) authUrl.searchParams.set('service', auth.service);
      if (auth.scope) authUrl.searchParams.set('scope', auth.scope);
      const tRes = await fetchWithRetry(authUrl.toString(), {}, 15000, 2);
      if (!tRes.ok) throw new Error(`Registry auth failed: HTTP ${tRes.status}`);
      const tJson = await tRes.json();
      tokenRef.token = tJson.token || tJson.access_token || null;
      if (tokenRef.token) {
        res = await fetchWithRetry(url, {
          headers: { ...headers, authorization: `Bearer ${tokenRef.token}` },
        }, timeoutMs, 2);
      }
    }
  }
  if (!res.ok) throw new Error(`Registry HTTP ${res.status} for ${url}`);
  return res;
}

/**
 * Pull an OCI/Docker image's layer blobs directly via Docker Registry HTTP API v2 (no Docker daemon needed)
 * and extract Alpine APK / Debian / Ubuntu DPKG OS packages.
 * Bounded to 120 MB total downloaded layers for safety.
 * @param {string} imageRef
 * @param {{ maxBytes?: number }} [options]
 */
export async function pullAndScanImage(imageRef, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_IMAGE_BYTES;
  const { registry, repository, tag } = parseImageRef(imageRef);
  const baseUrl = `https://${registry}/v2/${repository}`;
  const tokenRef = { token: null };
  const accept = [
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
  ].join(', ');

  let mRes = await registryFetch(`${baseUrl}/manifests/${encodeURIComponent(tag)}`, { accept }, tokenRef);
  let manifest = await mRes.json();

  if (Array.isArray(manifest.manifests) && manifest.manifests.length > 0) {
    const picked =
      manifest.manifests.find((m) => m.platform?.os === 'linux' && m.platform?.architecture === 'amd64') ??
      manifest.manifests.find((m) => m.platform?.os === 'linux') ??
      manifest.manifests[0];
    mRes = await registryFetch(`${baseUrl}/manifests/${encodeURIComponent(picked.digest)}`, { accept }, tokenRef);
    manifest = await mRes.json();
  }

  const layers = Array.isArray(manifest.layers) ? manifest.layers : [];
  let totalBytes = 0;
  let osInfo = { id: null, versionId: null };
  let apkText = null;
  let dpkgText = null;
  let layersScanned = 0;

  for (const layer of layers) {
    if (!layer?.digest) continue;
    if (totalBytes + (layer.size ?? 0) > maxBytes) {
      throw new Error(`Image "${imageRef}" exceeds ${Math.round(maxBytes / (1024 * 1024))} MB pull limit.`);
    }
    const bRes = await registryFetch(`${baseUrl}/blobs/${encodeURIComponent(layer.digest)}`, {}, tokenRef, 60000);
    const buf = Buffer.from(await bRes.arrayBuffer());
    totalBytes += buf.length;
    if (totalBytes > maxBytes) {
      throw new Error(`Image "${imageRef}" exceeded ${Math.round(maxBytes / (1024 * 1024))} MB pull limit.`);
    }
    layersScanned++;
    let files;
    try { files = parseTarEntries(buf); } catch { continue; }
    for (const f of files) {
      const p = f.name.replace(/^\/+/, '');
      if (p === 'etc/os-release' || p === 'usr/lib/os-release') {
        const text = f.data.toString('utf8');
        for (const line of text.split(/\r?\n/)) {
          const m = line.match(/^([A-Z_]+)=["']?([^"'\r\n]+)["']?$/);
          if (!m) continue;
          if (m[1] === 'ID') osInfo.id = m[2].toLowerCase();
          else if (m[1] === 'VERSION_ID') osInfo.versionId = m[2];
        }
      } else if (p === 'lib/apk/db/installed') apkText = f.data.toString('utf8');
      else if (p === 'lib/apk/db/.wh.installed') apkText = null;
      else if (p === 'var/lib/dpkg/status') dpkgText = f.data.toString('utf8');
      else if (p === 'var/lib/dpkg/.wh.status') dpkgText = null;
    }
  }

  const osvEcosystem = osInfo.id === 'alpine'
    ? (osInfo.versionId ? `Alpine:v${osInfo.versionId.split('.').slice(0, 2).join('.')}` : 'Alpine')
    : osInfo.id === 'debian'
      ? (osInfo.versionId ? `Debian:${osInfo.versionId.split('.')[0]}` : 'Debian')
      : osInfo.id === 'ubuntu'
        ? (osInfo.versionId ? `Ubuntu:${osInfo.versionId}` : 'Ubuntu')
        : null;

  const packages = [];
  if (apkText) {
    for (const p of parseApkInstalled(apkText)) {
      packages.push({
        ecosystem: 'alpine',
        osvEcosystem: osvEcosystem ?? 'Alpine',
        osRelease: osInfo.versionId,
        name: p.name,
        version: p.version,
        license: p.license,
        resolved: null,
        integrity: null,
        integrityAlgo: null,
        hasInstallScript: false,
        dev: false,
        optional: false,
        location: `apk:${p.name}@${p.version}`,
        sourceType: 'registry',
        isLocal: false,
        isGit: false,
        isPinnedGit: false,
        host: registry,
      });
    }
  }
  if (dpkgText) {
    const eco = osInfo.id === 'ubuntu' ? 'ubuntu' : 'debian';
    for (const p of parseDpkgStatus(dpkgText)) {
      packages.push({
        ecosystem: eco,
        osvEcosystem: osvEcosystem ?? (eco === 'ubuntu' ? 'Ubuntu' : 'Debian'),
        osRelease: osInfo.versionId,
        name: p.name,
        version: p.version,
        license: null,
        resolved: null,
        integrity: null,
        integrityAlgo: null,
        hasInstallScript: false,
        dev: false,
        optional: false,
        location: `dpkg:${p.name}@${p.version}`,
        sourceType: 'registry',
        isLocal: false,
        isGit: false,
        isPinnedGit: false,
        host: registry,
      });
    }
  }

  return {
    image: imageRef,
    os: { ...osInfo, osvEcosystem },
    layersScanned,
    bytesDownloaded: totalBytes,
    packages,
  };
}
