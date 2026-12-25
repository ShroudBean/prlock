import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { detectEcosystem, parseLockfile } from '../index.js';

const fixturesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const readFixture = (name) => fs.readFileSync(path.join(fixturesDir, name), 'utf8');

describe('detectEcosystem', () => {
  it('recognizes all supported lockfiles', () => {
    assert.equal(detectEcosystem('package-lock.json'), 'npm');
    assert.equal(detectEcosystem('apps/web/npm-shrinkwrap.json'), 'npm');
    assert.equal(detectEcosystem('pnpm-lock.yaml'), 'pnpm');
    assert.equal(detectEcosystem('services/api/Cargo.lock'), 'cargo');
    assert.equal(detectEcosystem('uv.lock'), 'uv');
    assert.equal(detectEcosystem('README.md'), null);
  });
});

describe('parseLockfile', () => {
  it('parses npm lockfile v3 including scoped packages and nested duplicates', () => {
    const parsed = parseLockfile(readFixture('npm-after-package-lock.json'), 'package-lock.json');
    assert.equal(parsed.ecosystem, 'npm');
    assert.equal(parsed.lockfileVersion, '3');
    const lodashes = parsed.packages.filter((p) => p.name === 'lodash');
    assert.equal(lodashes.length, 2);
    const sneaky = parsed.packages.find((p) => p.name === 'sneaky-post');
    assert.equal(sneaky.hasInstallScript, true);
    const unpinned = parsed.packages.find((p) => p.name === 'unpinned-git');
    assert.equal(unpinned.isGit, true);
    assert.equal(unpinned.isPinnedGit, false);
    const express = parsed.packages.find((p) => p.name === 'express');
    assert.equal(express.integrityAlgo, 'sha1');
    assert.equal(express.host, 'evil.example.com');
  });

  it('skips symlinked workspace entries in npm v3', () => {
    const parsed = parseLockfile(readFixture('npm-before-package-lock.json'), 'package-lock.json');
    assert.equal(parsed.packages.find((p) => p.name === 'local-pkg'), undefined);
  });

  it('falls back cleanly for npm lockfile v1', () => {
    const v1 = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        a: {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
          integrity: 'sha512-abc==',
          dependencies: {
            b: { version: '2.0.0', dev: true },
          },
        },
      },
    });
    const parsed = parseLockfile(v1, 'npm');
    assert.equal(parsed.packages.length, 2);
    assert.equal(parsed.packages[1].name, 'b');
    assert.equal(parsed.packages[1].dev, true);
  });

  it('parses pnpm v9 YAML with flow and block resolution maps and snapshots build flag', () => {
    const parsed = parseLockfile(readFixture('pnpm-after-pnpm-lock.yaml'), 'pnpm-lock.yaml');
    assert.equal(parsed.ecosystem, 'pnpm');
    assert.equal(parsed.lockfileVersion, '9.0');
    const scoped = parsed.packages.find((p) => p.name === '@scope/pkg');
    assert.equal(scoped.version, '1.0.0');
    assert.equal(scoped.integrity, 'sha512-CHANGED==');
    assert.equal(scoped.host, 'registry.npmjs.org');
    const foo = parsed.packages.find((p) => p.name === 'foo');
    assert.equal(foo.host, 'mirror.example.com');
    const evil = parsed.packages.find((p) => p.name === 'evil-build');
    assert.equal(evil.hasInstallScript, true);
    const gitDep = parsed.packages.find((p) => p.name === 'git-dep');
    assert.equal(gitDep.isGit, true);
    assert.equal(gitDep.isPinnedGit, true);
  });

  it('parses pnpm v6 keys with leading slash and peer suffix', () => {
    const v6 = `lockfileVersion: '6.0'
packages:
  /@scope/bar@3.2.1(react@18.2.0):
    resolution: {integrity: sha512-xyz==}
    requiresBuild: true
`;
    const parsed = parseLockfile(v6, 'pnpm-lock.yaml');
    assert.equal(parsed.packages.length, 1);
    assert.equal(parsed.packages[0].name, '@scope/bar');
    assert.equal(parsed.packages[0].version, '3.2.1');
    assert.equal(parsed.packages[0].hasInstallScript, true);
  });

  it('parses multi-document pnpm v9 lockfiles without snapshots clobbering packages', () => {
    const multiDoc = `---
lockfileVersion: '9.0'

packages:
  pnpm@12.29.0:
    resolution: {integrity: sha512-pnpmhash==}

snapshots:
  pnpm@12.29.0: {}
---
lockfileVersion: '9.0'

packages:
  vue@3.6.0:
    resolution: {integrity: sha512-vuehash==}

snapshots:
  vue@3.6.0: {}
`;
    const parsed = parseLockfile(multiDoc, 'pnpm-lock.yaml');
    assert.equal(parsed.packages.length, 2);
    const pnpmPkg = parsed.packages.find((p) => p.name === 'pnpm');
    assert.equal(pnpmPkg.version, '12.29.0');
    assert.equal(pnpmPkg.integrity, 'sha512-pnpmhash==');
    assert.equal(parsed.packages.some((p) => !p.name || p.name === 'undefined'), false);
  });

  it('parses pnpm lockfile v13 relaxed JSON second document with trailing commas', () => {
    const v13 = `---
lockfileVersion: '9.0'
packages:
  pnpm@12.30.1:
    resolution: {integrity: sha512-pnpm==}
snapshots:
  pnpm@12.30.1: {}
---
{
  "lockfileVersion": "13.0",
  "packages": {
    "@scope/comma-pkg@1.0.0": {
      "integrity": "sha512-abc,def==",
      "engines": {"node": ">=18",},
    },
    "@vitejs/local@file:playground/local": {},
  },
}
`;
    const parsed = parseLockfile(v13, 'pnpm-lock.yaml');
    assert.equal(parsed.lockfileVersion, '13.0');
    assert.equal(parsed.packages.length, 3);
    const commaPkg = parsed.packages.find((p) => p.name === '@scope/comma-pkg');
    assert.equal(commaPkg.integrity, 'sha512-abc,def==');
    const localPkg = parsed.packages.find((p) => p.name === '@vitejs/local');
    assert.equal(localPkg.isLocal, true);
  });

  it('skips npm v3 workspace keys without node_modules/ and preserves inBundle', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'monorepo', version: '1.0.0' },
        'workspaces/core': { name: '@mono/core', version: '1.0.0' },
        'node_modules/bundled-dep': { version: '2.0.0', inBundle: true },
        'node_modules/real-dep': {
          version: '1.2.3',
          resolved: 'https://registry.npmjs.org/real-dep/-/real-dep-1.2.3.tgz',
          integrity: 'sha512-ok==',
        },
      },
    });
    const parsed = parseLockfile(lock, 'package-lock.json');
    assert.equal(parsed.packages.length, 2);
    assert.equal(parsed.packages.find((p) => p.name === 'bundled-dep').inBundle, true);
    assert.equal(parsed.packages.find((p) => p.name === 'real-dep').inBundle, false);
  });

  it('merges multi-doc pnpm entries without losing integrity, resolved, or install-script flags', () => {
    const multi = `---
lockfileVersion: '9.0'
packages:
  foo@1.0.0:
    resolution: {integrity: sha512-keepme==}
    requiresBuild: true
---
lockfileVersion: '9.0'
packages:
  foo@1.0.0:
    resolution: {tarball: https://mirror.example.com/foo-1.0.0.tgz}
snapshots:
  /foo@1.0.0(react@18.2.0):
    requiresBuild: true
`;
    const parsed = parseLockfile(multi, 'pnpm-lock.yaml');
    assert.equal(parsed.packages.length, 1);
    assert.equal(parsed.packages[0].integrity, 'sha512-keepme==');
    assert.equal(parsed.packages[0].resolved, 'https://mirror.example.com/foo-1.0.0.tgz');
    assert.equal(parsed.packages[0].hasInstallScript, true);
  });

  it('ignores [package.metadata] sub-tables in uv.lock without closing [[package]] and parses git+ssh colon syntax', () => {
    const uv = `version = 1

[[package]]
name = "demo"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[package.metadata]
name = "wrong-name"
version = "9.9.9"

wheels = [
  { url = "https://files.pythonhosted.org/packages/demo-1.0.0.whl", hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
]
`;
    const parsed = parseLockfile(uv, 'uv.lock');
    assert.equal(parsed.packages.length, 1);
    assert.equal(parsed.packages[0].name, 'demo');
    assert.equal(parsed.packages[0].version, '1.0.0');

    const npmGit = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/scp-dep': {
          version: '1.0.0',
          resolved: 'git+ssh://git@github.com:org/repo.git#0123456789abcdef0123456789abcdef01234567',
        },
      },
    });
    const gitParsed = parseLockfile(npmGit, 'package-lock.json');
    assert.equal(gitParsed.packages[0].host, 'github.com');
    assert.equal(gitParsed.packages[0].isPinnedGit, true);
  });

  it('parses Cargo.lock workspace, registry, and git packages', () => {
    const parsed = parseLockfile(readFixture('cargo-after-Cargo.lock'), 'Cargo.lock');
    assert.equal(parsed.ecosystem, 'cargo');
    const local = parsed.packages.find((p) => p.name === 'my-workspace-crate');
    assert.equal(local.isLocal, true);
    const serde = parsed.packages.find((p) => p.name === 'serde');
    assert.equal(serde.host, 'crates.io');
    assert.equal(serde.integrityAlgo, 'sha256');
    const tokio = parsed.packages.find((p) => p.name === 'tokio');
    assert.equal(tokio.isGit, true);
    assert.equal(tokio.isPinnedGit, false);
  });

  it('parses uv.lock virtual packages, wheels, sdist hashes, and rev-pinned git sources', () => {
    const parsed = parseLockfile(readFixture('uv-after-uv.lock'), 'uv.lock');
    assert.equal(parsed.ecosystem, 'uv');
    const app = parsed.packages.find((p) => p.name === 'my-app');
    assert.equal(app.isLocal, true);
    const requests = parsed.packages.find((p) => p.name === 'requests');
    assert.equal(requests.host, 'pypi.org');
    assert.equal(Object.keys(requests.artifactHashes).length, 3);
    const gitPkg = parsed.packages.find((p) => p.name === 'custom-git-pkg');
    assert.equal(gitPkg.isGit, true);
    assert.equal(gitPkg.isPinnedGit, true);
  });

  it('parses yarn.lock v1 Classic and Berry v2/v3/v4 YAML', () => {
    const yarnV1 = [
      '# yarn lockfile v1',
      '',
      '"@scope/demo@^1.0.0", "@scope/demo@~1.0.1":',
      '  version "1.0.2"',
      '  resolved "https://registry.yarnpkg.com/@scope/demo/-/demo-1.0.2.tgz#abc123"',
      '  integrity sha512-abcdef==',
      '  dependencies:',
      '    lodash "^4.17.21"',
    ].join('\n');
    const v1 = parseLockfile(yarnV1, 'yarn.lock');
    assert.equal(v1.ecosystem, 'yarn');
    assert.equal(v1.packages.length, 1);
    assert.equal(v1.packages[0].name, '@scope/demo');
    assert.equal(v1.packages[0].version, '1.0.2');
    assert.equal(v1.packages[0].host, 'registry.yarnpkg.com');
    assert.equal(v1.packages[0].integrityAlgo, 'sha512');

    const yarnBerry = [
      '__metadata:',
      '  version: 8',
      '',
      '"lodash@npm:^4.17.21":',
      '  version: 4.17.21',
      '  resolution: "lodash@npm:4.17.21"',
      '  checksum: ' + 'a'.repeat(128),
      '',
      '"my-app@workspace:.":',
      '  version: 0.0.0-use.local',
      '  resolution: "my-app@workspace:."',
    ].join('\n');
    const berry = parseLockfile(yarnBerry, 'yarn.lock');
    assert.equal(berry.ecosystem, 'yarn');
    assert.equal(berry.lockfileVersion, '8');
    assert.equal(berry.packages.length, 1);
    assert.equal(berry.packages[0].name, 'lodash');
    assert.equal(berry.packages[0].integrityAlgo, 'sha512');
  });

  it('parses poetry.lock with per-artifact hashes and git source', () => {
    const poetry = [
      '[[package]]',
      'name = "requests"',
      'version = "2.32.3"',
      'optional = false',
      'files = [',
      '  {file = "requests-2.32.3-py3-none-any.whl", hash = "sha256:111111"},',
      '  {file = "requests-2.32.3.tar.gz", hash = "sha256:222222"},',
      ']',
      '',
      '[[package]]',
      'name = "internal-git"',
      'version = "0.1.0"',
      '[package.source]',
      'type = "git"',
    ].join('\n');
    const parsed = parseLockfile(poetry, 'poetry.lock');
    assert.equal(parsed.ecosystem, 'poetry');
    assert.equal(parsed.packages.length, 2);
    assert.equal(Object.keys(parsed.packages[0].artifactHashes).length, 2);
    assert.equal(parsed.packages[0].integrityAlgo, 'sha256');
  });

  it('parses go.sum tracking module zip and go.mod hashes', () => {
    const goSum = [
      'github.com/gin-gonic/gin v1.10.0 h1:4idfwBJMZ3qB2W5dK6mN7t8y9z0=',
      'github.com/gin-gonic/gin v1.10.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      'golang.org/x/net v0.27.0 h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    ].join('\n');
    const parsed = parseLockfile(goSum, 'go.sum');
    assert.equal(parsed.ecosystem, 'go');
    assert.equal(parsed.packages.length, 2);
    const gin = parsed.packages.find((p) => p.name === 'github.com/gin-gonic/gin');
    assert.equal(gin.version, 'v1.10.0');
    assert.equal(gin.integrityAlgo, 'sha256');
    assert.ok(gin.artifactHashes['module.zip']);
    assert.ok(gin.artifactHashes['go.mod']);
  });

  it('throws clear error on invalid JSON or unsupported type', () => {
    assert.throws(() => parseLockfile('{broken', 'package-lock.json'), /Invalid package-lock\.json/);
    assert.throws(() => parseLockfile('', 'unknown.lock'), /Unsupported lockfile type/);
  });
});
