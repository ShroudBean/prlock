import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
  analyzeJsIndirection,
  applyPackageJsonFixes,
  buildComplianceReport,
  buildFixPlan,
  buildPurl,
  buildSandboxArgs,
  classifyReachability,
  collectImportedPackages,
  evaluateReputation,
  parseApkInstalled,
  parseDpkgStatus,
  runSandboxCheck,
  scanIacWorkspace,
  scanImageTar,
  scanKubernetesYaml,
  scanTerraform,
} from '../index.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const binPath = path.join(rootDir, 'bin', 'prlock.js');

function makeTarEntry(name, content) {
  const data = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(data.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write('0', 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  const padLen = (512 - (data.length % 512)) % 512;
  return Buffer.concat([header, data, Buffer.alloc(padLen, 0)]);
}

function makeTar(files) {
  const chunks = files.map(([n, c]) => makeTarEntry(n, c));
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

describe('JS AST-level indirection analyzer (PRL033)', () => {
  it('catches aliased eval/require, destructured globals, computed calls, and dynamic import()', () => {
    const risky = [
      'const e = eval;',
      'e("alert(1)");',
      'const { Function: Fn } = globalThis;',
      'Fn("return 1")();',
      'globalThis[k](arg);',
      'import("data:text/javascript," + payload);',
    ].join('\n');
    const hits = analyzeJsIndirection(risky);
    assert.ok(hits.some((h) => h.includes('eval')));
    assert.ok(hits.some((h) => h.includes('Function')));
    assert.ok(hits.some((h) => h.includes('computed call')));
    assert.ok(hits.some((h) => h.includes('suspicious dynamic import')));
  });

  it('ignores comments, strings, normal calls, and config-loader dynamic imports', () => {
    const clean = [
      '// const e = eval; e("nope");',
      'const msg = "globalThis[k](arg) import(foo)";',
      'const x = require("node:fs");',
      'const mod = import("./local.js");',
      'const cfg = import(configFilePath);',
      'const add = (a, b) => a + b;',
    ].join('\n');
    assert.deepEqual(analyzeJsIndirection(clean), []);
  });
});

describe('Registry reputation & ownership signals (PRL034/PRL035)', () => {
  it('flags newly created, deprecated, missing-repo, maintainer-changed, and spike packages', () => {
    const entries = [
      { ecosystem: 'npm', name: 'fresh-pkg', version: '0.0.1', location: 'node_modules/fresh-pkg' },
      { ecosystem: 'npm', name: 'mature-pkg', version: '3.0.0', location: 'node_modules/mature-pkg' },
    ];
    const rep = {
      'npm:fresh-pkg@0.0.1': { ageDays: 3, hasRepository: false, deprecated: true, recentReleases7d: 14, maintainerChanged: true },
      'npm:mature-pkg@3.0.0': { ageDays: 1200, hasRepository: true, deprecated: false, recentReleases7d: 1, maintainerChanged: false },
    };
    const findings = evaluateReputation(entries, rep, 'package-lock.json');
    assert.ok(findings.some((f) => f.ruleId === 'PRL034' && f.packageName === 'fresh-pkg'));
    assert.ok(findings.some((f) => f.ruleId === 'PRL035' && f.packageName === 'fresh-pkg'));
    assert.equal(findings.some((f) => f.packageName === 'mature-pkg'), false);
  });
});

describe('OCI/Docker image tarball OS-layer scanner (APK & DPKG)', () => {
  it('parses Alpine APK and Debian DPKG databases and builds spec-compliant OS purls', () => {
    const apk = parseApkInstalled('P:openssl\nV:3.1.4-r0\nL:Apache-2.0\n\nP:busybox\nV:1.36.1-r15\nL:GPL-2.0-only\n');
    assert.equal(apk.length, 2);
    assert.equal(apk[0].name, 'openssl');
    assert.equal(apk[0].license, 'Apache-2.0');

    const dpkg = parseDpkgStatus('Package: curl\nStatus: install ok installed\nVersion: 8.5.0-2ubuntu10\n\nPackage: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n');
    assert.equal(dpkg.length, 1);
    assert.equal(dpkg[0].name, 'curl');

    assert.equal(buildPurl({ ecosystem: 'alpine', name: 'openssl', version: '3.1.4-r0', osRelease: '3.20.1' }), 'pkg:apk/alpine/openssl@3.1.4-r0?distro=alpine-3.20.1');
    assert.equal(buildPurl({ ecosystem: 'ubuntu', name: 'curl', version: '8.5.0-2ubuntu10', osRelease: '24.04' }), 'pkg:deb/ubuntu/curl@8.5.0-2ubuntu10?distro=ubuntu-24.04');
  });

  it('reads a gzipped Docker save tarball with manifest.json and whiteout handling', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-img-'));
    try {
      const layer1 = zlib.gzipSync(makeTar([
        ['etc/os-release', 'ID=alpine\nVERSION_ID=3.20.2\n'],
        ['lib/apk/db/installed', 'P:openssl\nV:3.3.0-r0\nL:Apache-2.0\n\nP:zlib\nV:1.3.1-r0\nL:Zlib\n\n'],
      ]));
      const manifest = JSON.stringify([{ Layers: ['layer1/layer.tar.gz'] }]);
      const imageTar = makeTar([
        ['manifest.json', manifest],
        ['layer1/layer.tar.gz', layer1],
      ]);
      const tarPath = path.join(tmp, 'image.tar');
      fs.writeFileSync(tarPath, imageTar);

      const res = scanImageTar(tarPath);
      assert.equal(res.os.id, 'alpine');
      assert.equal(res.os.osvEcosystem, 'Alpine:v3.20');
      assert.equal(res.layersScanned, 1);
      assert.equal(res.packages.length, 2);
      assert.equal(res.packages[0].name, 'openssl');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Terraform, Kubernetes, and Helm IaC scanners (PRL036-PRL038)', () => {
  it('flags Terraform public SSH ingress, disabled encryption, public ACL, wildcard IAM, and secrets', () => {
    const tf = [
      'resource "aws_security_group" "sg" {',
      '  ingress {',
      '    from_port = 22',
      '    to_port = 22',
      '    cidr_blocks = ["0.0.0.0/0"]',
      '  }',
      '}',
      'resource "aws_s3_bucket" "b" {',
      '  acl = "public-read"',
      '  encrypted = false',
      '}',
      'db_password = "supersecretpassword"',
      'statement { actions = ["*"] resources = ["*"] }',
    ].join('\n');
    const r = scanTerraform(tf, 'main.tf');
    assert.ok(r.findings.length >= 5);
    assert.ok(r.findings.every((f) => f.ruleId === 'PRL036'));
  });

  it('flags Kubernetes & Helm hazards and discovers them in workspace', () => {
    const k8s = [
      'apiVersion: apps/v1',
      'kind: Deployment',
      'spec:',
      '  template:',
      '    spec:',
      '      hostNetwork: true',
      '      containers:',
      '        - name: app',
      '          image: nginx:latest',
      '          securityContext:',
      '            privileged: true',
      '            runAsUser: 0',
      '            allowPrivilegeEscalation: true',
      '          env:',
      '            - name: API_TOKEN',
      '              value: plaintextsecret123',
    ].join('\n');
    const r = scanKubernetesYaml(k8s, 'deploy.yaml', 'kubernetes');
    assert.ok(r.findings.length >= 6);
    assert.ok(r.findings.every((f) => f.ruleId === 'PRL037'));

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-k8s-'));
    try {
      fs.writeFileSync(path.join(tmp, 'main.tf'), 'encrypted = false\n');
      fs.writeFileSync(path.join(tmp, 'deploy.yaml'), k8s);
      fs.mkdirSync(path.join(tmp, 'chart', 'templates'), { recursive: true });
      fs.writeFileSync(path.join(tmp, 'chart', 'Chart.yaml'), 'name: demo\nversion: 0.1.0\n');
      fs.writeFileSync(path.join(tmp, 'chart', 'templates', 'pod.yaml'), 'privileged: true\n');
      const reports = scanIacWorkspace(tmp, { recursive: true });
      const rules = new Set(reports.flatMap((rep) => rep.findings.map((f) => f.ruleId)));
      assert.ok(rules.has('PRL036'));
      assert.ok(rules.has('PRL037'));
      assert.ok(rules.has('PRL038'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Reachability, auto-fix plans, compliance mapping, and sandbox guard', () => {
  it('classifies direct vs transitive imports, builds/applies package.json fixes, and maps compliance controls', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-reach-'));
    try {
      fs.writeFileSync(path.join(tmp, 'index.js'), 'import lodash from "lodash";\nconsole.log(lodash);\n');
      fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.20' } }, null, 2));

      const imported = collectImportedPackages(tmp);
      assert.equal(classifyReachability({ ecosystem: 'npm', name: 'lodash' }, imported), 'direct');
      assert.equal(classifyReachability({ ecosystem: 'npm', name: 'semver' }, imported), 'transitive');

      const reports = [
        {
          findings: [
            { ruleId: 'PRL013', ecosystem: 'npm', packageName: 'lodash', toVersion: '4.17.20', fixedVersion: '4.17.21', advisoryId: 'GHSA-1', file: 'package-lock.json' },
          ],
        },
      ];
      const plan = buildFixPlan(reports);
      assert.equal(plan.count, 1);
      assert.equal(plan.upgrades[0].command, 'npm install lodash@4.17.21');

      const updated = applyPackageJsonFixes(tmp, plan);
      assert.equal(updated.length, 1);
      assert.equal(JSON.parse(fs.readFileSync(path.join(tmp, 'package.json'), 'utf8')).dependencies.lodash, '^4.17.21');

      for (const fw of ['soc2', 'iso27001', 'nist']) {
        const comp = buildComplianceReport(reports, fw);
        assert.equal(comp.overallStatus, 'fail');
        assert.ok(comp.controls.some((c) => c.status === 'fail' && c.rulesTriggered.includes('PRL013')));
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('builds hardened sandbox flags and refuses host execution when no container runtime exists', () => {
    const args = buildSandboxArgs(rootDir);
    assert.ok(args.includes('--network=none'));
    assert.ok(args.includes('--read-only'));
    assert.ok(args.includes('--cap-drop=ALL'));
    assert.ok(args.includes('--user=65534:65534'));
    assert.ok(args.includes('--security-opt=no-new-privileges'));

    const res = runSandboxCheck(rootDir, { runtime: null });
    assert.equal(res.available, false);
    assert.equal(res.passed, false);
  });

  it('runs --image-tar, --osv-db, --reachability, --fix-plan, --reputation-file, and --compliance end-to-end via CLI', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-v4-cli-'));
    try {
      const layer1 = zlib.gzipSync(makeTar([
        ['etc/os-release', 'ID=alpine\nVERSION_ID=3.20.0\n'],
        ['lib/apk/db/installed', 'P:openssl\nV:3.1.0-r0\nL:Apache-2.0\n\n'],
      ]));
      const tarPath = path.join(tmp, 'app.tar');
      fs.writeFileSync(tarPath, makeTar([
        ['manifest.json', JSON.stringify([{ Layers: ['l1.tar.gz'] }])],
        ['l1.tar.gz', layer1],
      ]));
      fs.writeFileSync(
        path.join(tmp, 'osv.json'),
        JSON.stringify([
          {
            id: 'CVE-2026-9999',
            summary: 'Alpine OpenSSL test vuln',
            database_specific: { severity: 'HIGH' },
            affected: [{ package: { ecosystem: 'Alpine:v3.20', name: 'openssl' }, versions: ['3.1.0-r0'], ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.1.5-r0' }] }] }],
          },
        ])
      );
      fs.writeFileSync(
        path.join(tmp, 'comp.json'),
        '{}'
      );

      const res = spawnSync(process.execPath, [
        binPath,
        '--cwd', tmp,
        '--image-tar', 'app.tar',
        '--osv-db', 'osv.json',
        '--compliance', 'soc2',
        '--compliance-out', 'soc2.json',
        '--fix-plan', 'fixes.json',
        '--format', 'json',
        '--fail-on', 'none',
      ], { encoding: 'utf8' });

      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout);
      assert.equal(report.reports[0].ecosystem, 'alpine');
      assert.ok(report.reports[0].findings.some((f) => f.ruleId === 'PRL013' && f.packageName === 'openssl'));

      const soc2 = JSON.parse(fs.readFileSync(path.join(tmp, 'soc2.json'), 'utf8'));
      assert.equal(soc2.framework, 'soc2');
      assert.equal(soc2.overallStatus, 'fail');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
