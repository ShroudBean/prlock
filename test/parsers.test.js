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

  it('throws clear error on invalid JSON or unsupported type', () => {
    assert.throws(() => parseLockfile('{broken', 'package-lock.json'), /Invalid package-lock\.json/);
    assert.throws(() => parseLockfile('', 'unknown.lock'), /Unsupported lockfile type/);
  });
});
