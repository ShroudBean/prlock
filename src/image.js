import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

function readNullTerminated(buf, start, len) {
  const slice = buf.subarray(start, start + len);
  const zero = slice.indexOf(0);
  return slice.subarray(0, zero >= 0 ? zero : len).toString('utf8');
}

function parseOctal(buf, start, len) {
  const raw = readNullTerminated(buf, start, len).trim();
  if (!raw) return 0;
  return Number.parseInt(raw, 8) || 0;
}

/**
 * Pure-JS POSIX ustar tar archive reader (zero dependencies).
 * Supports regular files and GNU long-name (`././@LongLink`) headers.
 * @param {Buffer} input
 * @returns {Array<{ name: string, type: string, data: Buffer }>}
 */
export function parseTarEntries(input) {
  let buf = input;
  // Auto-decompress gzipped tar stream (magic 0x1f 0x8b)
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    buf = zlib.gunzipSync(buf);
  }
  const entries = [];
  let offset = 0;
  let longName = null;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const rawName = readNullTerminated(header, 0, 100);
    const prefix = readNullTerminated(header, 345, 155);
    const size = parseOctal(header, 124, 12);
    const typeFlag = String.fromCharCode(header[156] || 0x30);
    offset += 512;

    const dataEnd = Math.min(offset + size, buf.length);
    const data = buf.subarray(offset, dataEnd);
    const padded = Math.ceil(size / 512) * 512;
    offset += padded;

    if (typeFlag === 'L') {
      longName = data.toString('utf8').replace(/\0+$/, '');
      continue;
    }

    const fullName = longName ?? (prefix ? `${prefix}/${rawName}` : rawName);
    longName = null;
    const normName = fullName.replace(/^\.\//, '');
    entries.push({ name: normName, type: typeFlag, data });
  }
  return entries;
}

function parseOsRelease(text) {
  let id = null;
  let versionId = null;
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^([A-Z_]+)=["']?([^"'\r\n]+)["']?$/);
    if (!m) continue;
    if (m[1] === 'ID') id = m[2].toLowerCase();
    else if (m[1] === 'VERSION_ID') versionId = m[2];
  }
  return { id, versionId };
}

/**
 * Parse Alpine `/lib/apk/db/installed` package database.
 * @param {string} text
 * @returns {Array<{ name: string, version: string, license: string | null, origin: string | null }>}
 */
export function parseApkInstalled(text) {
  const pkgs = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    let name = null;
    let version = null;
    let license = null;
    let origin = null;
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('P:')) name = line.slice(2).trim();
      else if (line.startsWith('V:')) version = line.slice(2).trim();
      else if (line.startsWith('L:')) license = line.slice(2).trim() || null;
      else if (line.startsWith('o:')) origin = line.slice(2).trim() || null;
    }
    if (name && version) pkgs.push({ name, version, license, origin });
  }
  return pkgs;
}

/**
 * Parse Debian/Ubuntu `/var/lib/dpkg/status` package database.
 * @param {string} text
 * @returns {Array<{ name: string, version: string, license: string | null, source: string | null }>}
 */
export function parseDpkgStatus(text) {
  const pkgs = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    let name = null;
    let version = null;
    let status = '';
    let source = null;
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('Package:')) name = line.slice(8).trim();
      else if (line.startsWith('Version:')) version = line.slice(8).trim();
      else if (line.startsWith('Status:')) status = line.slice(7).trim();
      else if (line.startsWith('Source:')) source = line.slice(7).trim().split(/\s+/)[0];
    }
    if (name && version && (!status || status.includes('installed'))) {
      pkgs.push({ name, version, license: null, source });
    }
  }
  return pkgs;
}

function osvEcoForImage(osInfo) {
  if (!osInfo?.id) return null;
  if (osInfo.id === 'alpine') {
    const mm = osInfo.versionId ? osInfo.versionId.split('.').slice(0, 2).join('.') : '';
    return mm ? `Alpine:v${mm}` : 'Alpine';
  }
  if (osInfo.id === 'debian') {
    const maj = osInfo.versionId ? osInfo.versionId.split('.')[0] : '';
    return maj ? `Debian:${maj}` : 'Debian';
  }
  if (osInfo.id === 'ubuntu') {
    return osInfo.versionId ? `Ubuntu:${osInfo.versionId}` : 'Ubuntu';
  }
  return null;
}

/**
 * Inspect a Docker (`docker save`) or OCI image tarball for OS-layer packages (Alpine APK & Debian/Ubuntu DPKG).
 * Zero dependencies (uses built-in `node:zlib` + pure-JS POSIX tar parser).
 * Note: RPM BerkeleyDB/SQLite databases are not parsed in zero-dependency mode.
 * @param {string} tarPath
 * @returns {{ os: { id: string | null, versionId: string | null, osvEcosystem: string | null }, layersScanned: number, packages: Array<any> }}
 */
export function scanImageTar(tarPath) {
  const resolved = path.resolve(tarPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Image tarball not found: ${tarPath}`);
  }
  const outerEntries = parseTarEntries(fs.readFileSync(resolved));
  const byName = new Map(outerEntries.map((e) => [e.name, e.data]));

  // Locate ordered layer archives from Docker manifest.json or OCI index.json
  const layerBuffers = [];
  if (byName.has('manifest.json')) {
    try {
      const manifest = JSON.parse(byName.get('manifest.json').toString('utf8'));
      const layers = Array.isArray(manifest) && Array.isArray(manifest[0]?.Layers) ? manifest[0].Layers : [];
      for (const l of layers) {
        const key = String(l).replace(/^\.\//, '');
        if (byName.has(key)) layerBuffers.push(byName.get(key));
      }
    } catch {
      // fallback below
    }
  } else if (byName.has('index.json')) {
    try {
      const index = JSON.parse(byName.get('index.json').toString('utf8'));
      const desc = index?.manifests?.[0];
      if (desc?.digest) {
        const mKey = `blobs/${desc.digest.replace(':', '/')}`;
        if (byName.has(mKey)) {
          const m = JSON.parse(byName.get(mKey).toString('utf8'));
          for (const layer of m?.layers ?? []) {
            const lKey = `blobs/${String(layer.digest).replace(':', '/')}`;
            if (byName.has(lKey)) layerBuffers.push(byName.get(lKey));
          }
        }
      }
    } catch {
      // fallback below
    }
  }

  // Fallback: treat any layer.tar / layer.tar.gz inside tar, or the tar itself as a single rootfs layer
  if (layerBuffers.length === 0) {
    const innerTars = outerEntries.filter((e) => /layer\.tar(\.gz)?$/i.test(e.name));
    if (innerTars.length > 0) {
      for (const t of innerTars) layerBuffers.push(t.data);
    } else {
      layerBuffers.push(fs.readFileSync(resolved));
    }
  }

  let osInfo = { id: null, versionId: null };
  let apkText = null;
  let dpkgText = null;

  for (const layerBuf of layerBuffers) {
    let files;
    try {
      files = parseTarEntries(layerBuf);
    } catch {
      continue;
    }
    for (const f of files) {
      const p = f.name.replace(/^\/+/, '');
      if (p === 'etc/os-release' || p === 'usr/lib/os-release') {
        osInfo = parseOsRelease(f.data.toString('utf8'));
      } else if (p === 'lib/apk/db/installed') {
        apkText = f.data.toString('utf8');
      } else if (p === 'lib/apk/db/.wh.installed') {
        apkText = null;
      } else if (p === 'var/lib/dpkg/status') {
        dpkgText = f.data.toString('utf8');
      } else if (p === 'var/lib/dpkg/.wh.status') {
        dpkgText = null;
      }
    }
  }

  const osvEcosystem = osvEcoForImage(osInfo);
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
        host: null,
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
        host: null,
      });
    }
  }

  return {
    os: { ...osInfo, osvEcosystem },
    layersScanned: layerBuffers.length,
    packages,
  };
}
