import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  analyzeJsIndirection,
  auditLockfile,
  collectImportedPackages,
  detectTyposquat,
  parseLockfile,
  scanDockerfile,
  scanInstalledPackages,
  scanPythonSource,
  scanSecretsWorkspace,
  scanTerraform,
  scanTextForSecrets,
} from '../index.js';

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'prlock.js');

describe('210-repo benchmark regression fixes', () => {
  it('Go go.sum uses proxy.golang.org host instead of module import domain (no PRL004 FP under --strict-registry)', () => {
    const goSum = [
      'go.yaml.in/yaml/v2 v2.4.4 h1:abc=',
      'go.yaml.in/yaml/v2 v2.4.4/go.mod h1:def=',
      'gopkg.in/ini.v1 v1.67.0 h1:ghi=',
    ].join('\n');
    const parsed = parseLockfile(goSum, 'go.sum');
    assert.equal(parsed.packages[0].host, 'proxy.golang.org');
    const report = auditLockfile(parsed, { file: 'go.sum', strictRegistry: true });
    assert.equal(report.findings.some((f) => f.ruleId === 'PRL004'), false);
  });

  it('Yarn multi-descriptor headers never leak stray leading quotes into package names', () => {
    const yarn = [
      '__metadata:',
      '  version: 8',
      '',
      '"fsevents@npm:^2.3.3, fsevents@npm:^2.3.2":',
      '  version: 2.3.3',
      '  resolution: "fsevents@npm:2.3.3"',
      '',
    ].join('\n');
    const parsed = parseLockfile(yarn, 'yarn.lock');
    assert.equal(parsed.packages.length, 1);
    assert.equal(parsed.packages[0].name, 'fsevents');
    assert.ok(!parsed.packages[0].name.includes('"'));
  });

  it('PRL009 emits at most one finding per package in audit mode', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', version: '1.0.0' },
        'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-1' },
        'node_modules/x/node_modules/a': { version: '2.0.0', resolved: 'https://registry.npmjs.org/a/-/a-2.0.0.tgz', integrity: 'sha512-2' },
        'node_modules/y/node_modules/a': { version: '3.0.0', resolved: 'https://registry.npmjs.org/a/-/a-3.0.0.tgz', integrity: 'sha512-3' },
      },
    });
    const report = auditLockfile(parseLockfile(lock, 'package-lock.json'), { file: 'package-lock.json' });
    const prl009 = report.findings.filter((f) => f.ruleId === 'PRL009');
    assert.equal(prl009.length, 1);
    assert.ok(prl009[0].message.includes('1.0.0, 2.0.0, 3.0.0'));
  });

  it('PRL014 suppresses legitimate sibling packages caught across 210 repos while keeping real typosquats', () => {
    assert.equal(detectTyposquat('preact', 'npm'), null);
    assert.equal(detectTyposquat('color', 'npm'), null);
    assert.equal(detectTyposquat('dargs', 'npm'), null);
    assert.equal(detectTyposquat('crypt', 'npm'), null);
    assert.equal(detectTyposquat('hypher', 'cargo'), null);
    assert.equal(detectTyposquat('base62', 'cargo'), null);
    assert.equal(detectTyposquat('pyaml', 'uv'), null);
    assert.equal(detectTyposquat('lodahs', 'npm'), 'lodash');
    assert.equal(detectTyposquat('reqeusts', 'uv'), 'requests');
  });

  it('reachability ignores quoted Go strings and commented imports outside import statements', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-go-reach-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'main.go'),
        [
          'package main',
          '// import "github.com/commented/pkg"',
          'import (',
          '  "fmt"',
          '  alias "github.com/real/mod/sub"',
          ')',
          'import "golang.org/x/text"',
          'func main() {',
          '  _ = fmt.Sprint("github.com/not-imported/pkg")',
          '  _ = alias.Run',
          '}',
        ].join('\n')
      );
      const imports = collectImportedPackages(tmp);
      assert.ok(imports.has('go:github.com/real/mod/sub'));
      assert.ok(imports.has('go:golang.org/x/text'));
      assert.equal(imports.has('go:github.com/not-imported/pkg'), false);
      assert.equal(imports.has('go:github.com/commented/pkg'), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('PRL031 catches base64.b64decode inside subprocess calls and root setup.py without .venv', () => {
    const evilSetup = 'from setuptools import setup\nimport subprocess, base64\nsubprocess.Popen(["sh", "-c", base64.b64decode("ZWNobyBoaQ==")])\nsetup(name="x")\n';
    assert.ok(scanPythonSource(evilSetup, 'setup.py', true));

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-py-setup-'));
    try {
      fs.writeFileSync(path.join(tmp, 'setup.py'), evilSetup);
      const res = scanInstalledPackages(
        tmp,
        [{ ecosystem: 'uv', name: 'requests', version: '2.32.0', isLocal: false }],
        'uv.lock'
      );
      assert.ok(res.findings.some((f) => f.ruleId === 'PRL031'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('PRL023 ignores Dockerfile *_FILE / *_PATH / *_DIR secret pointer vars while flagging secret values', () => {
    const df = [
      'FROM alpine:3.20',
      'ENV ANSIBLE_VAULT_PASSWORD_FILE=/run/secrets/vault',
      'ENV TLS_KEY_PATH=/etc/ssl/key.pem',
      'ENV API_KEY=changeme',
      'USER nobody',
    ].join('\n');
    const report = scanDockerfile(df, 'Dockerfile');
    const prl023 = report.findings.filter((f) => f.ruleId === 'PRL023');
    assert.equal(prl023.length, 1);
    assert.ok(prl023[0].message.includes('API_KEY'));
  });

  it('scanSecretsWorkspace skips test/fixtures directories and lock/svg files', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-sec-skip-'));
    try {
      const fakeAws = 'AKIA' + '1234567890ABCDEF';
      fs.mkdirSync(path.join(tmp, 'tests'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'fixtures'), { recursive: true });
      fs.writeFileSync(path.join(tmp, 'tests', 'dummy.js'), `const k = "${fakeAws}";\n`);
      fs.writeFileSync(path.join(tmp, 'fixtures', 'sample.env'), `AWS=${fakeAws}\n`);
      fs.writeFileSync(path.join(tmp, 'icon.svg'), `<svg>${fakeAws}</svg>`);
      fs.writeFileSync(path.join(tmp, 'real.env'), `AWS=${fakeAws}\n`);
      const reports = scanSecretsWorkspace(tmp);
      assert.equal(reports.length, 1);
      assert.equal(reports[0].file, 'real.env');
      assert.ok(!JSON.stringify(reports).includes(fakeAws));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('analyzeJsIndirection respects block scopes and catch(e) shadowing', () => {
    const clean = [
      '{ const e = eval; }',
      'function f(x) { try { x(); } catch (e) { e(); } }',
    ].join('\n');
    assert.deepEqual(analyzeJsIndirection(clean), []);

    const shadowed = [
      'const e = eval;',
      'function ok() { try { run(); } catch (e) { e(); } }',
      'function safe() { const e = () => 1; e(); }',
    ].join('\n');
    assert.deepEqual(analyzeJsIndirection(shadowed), []);

    const evil = 'function bad() { const e = eval; return e("1+1"); }';
    assert.ok(analyzeJsIndirection(evil).length > 0);
  });

  it('--sandbox / --sandbox-trace work standalone outside git repos', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-sb-standalone-'));
    try {
      let stderr = '';
      try {
        execFileSync(process.execPath, [BIN, '--cwd', tmp, '--sandbox'], { encoding: 'utf8', stdio: 'pipe' });
      } catch (err) {
        stderr = err.stderr ?? '';
      }
      assert.ok(!stderr.includes('Not inside a git repository'), `unexpected git error: ${stderr}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('809-repo catches: suppresses IMDSv2 http_tokens, sk-xxx placeholders, and second-wave legit sibling packages', () => {
    const tf = 'metadata_options {\n  http_tokens = "required"\n}\n';
    assert.equal(scanTerraform(tf, 'main.tf').findings.length, 0);

    const dummyKey = 'sk-' + 'x'.repeat(40);
    assert.equal(scanTextForSecrets(`OPENAI_API_KEY=${dummyKey}`, 'docker-compose.yml').length, 0);

    for (const [pkg, eco] of [
      ['react-rnd', 'npm'], ['semiver', 'npm'], ['mquery', 'npm'], ['tslint', 'npm'],
      ['manyhow', 'cargo'], ['cbindgen', 'cargo'], ['iter_tools', 'cargo'],
    ]) {
      assert.equal(detectTyposquat(pkg, eco), null, `expected ${pkg} (${eco}) to be allowlisted`);
    }
  });
});
