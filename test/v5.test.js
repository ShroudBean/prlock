import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  buildTraceSandboxArgs,
  buildWebhookPayload,
  maskSecret,
  openFixPullRequest,
  parseBehaviorTrace,
  parseImageRef,
  scaffoldWatchWorkflow,
  scanComposeOrCloudFormation,
  scanSecretsWorkspace,
  scanTextForSecrets,
  startLocalDashboard,
} from '../index.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const binPath = path.join(rootDir, 'bin', 'prlock.js');

describe('Continuous watch, webhooks & auto-fix PR (src/watch.js)', () => {
  it('scaffolds scheduled watch workflow and prevents accidental overwrite', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-watch-'));
    try {
      const rel = scaffoldWatchWorkflow(tmp);
      assert.equal(rel, '.github/workflows/prlock-watch.yml');
      const content = fs.readFileSync(path.join(tmp, rel), 'utf8');
      assert.ok(content.includes('schedule:'));
      assert.ok(content.includes('upload-sarif'));
      assert.throws(() => scaffoldWatchWorkflow(tmp), /already exists/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('formats Discord, Slack, and generic webhook payloads and supports read-only dry-run PR', async () => {
    const reports = [
      {
        findings: [
          { ruleId: 'PRL013', severity: 'critical', packageName: 'lodash', message: 'CVE test' },
        ],
      },
    ];
    assert.ok('content' in buildWebhookPayload('https://discord.com/api/webhooks/1/2', reports));
    assert.ok('text' in buildWebhookPayload('https://hooks.slack.com/services/a/b/c', reports));
    assert.equal(buildWebhookPayload('https://example.com/hook', reports).tool, 'prlock');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-pr-'));
    try {
      const original = JSON.stringify({ dependencies: { lodash: '^4.17.20' } }, null, 2);
      fs.writeFileSync(path.join(tmp, 'package.json'), original);
      const res = await openFixPullRequest(
        tmp,
        { upgrades: [{ ecosystem: 'npm', packageName: 'lodash', fromVersion: '4.17.20', toVersion: '4.17.21', command: 'npm install lodash@4.17.21', advisories: ['GHSA-1'] }] },
        { dryRun: true }
      );
      assert.equal(res.dryRun, true);
      assert.equal(res.updatedSpecs.length, 1);
      // Must NOT mutate package.json in dry-run mode
      assert.equal(fs.readFileSync(path.join(tmp, 'package.json'), 'utf8'), original);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Redacted secret scanner (PRL041)', () => {
  it('detects leaked keys/tokens and private keys while masking every plaintext secret', () => {
    const awsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const ghTok = ['ghp_', 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8'].join('');
    const pem = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('');
    const sample = `AWS=${awsKey}\nGH=${ghTok}\n${pem}\n`;

    const findings = scanTextForSecrets(sample, 'config.env');
    assert.equal(findings.length, 3);
    assert.ok(findings.every((f) => f.ruleId === 'PRL041'));
    const serialized = JSON.stringify(findings);
    assert.ok(!serialized.includes(awsKey));
    assert.ok(!serialized.includes(ghTok));
    assert.ok(!serialized.includes(pem));
    assert.equal(maskSecret(awsKey), 'AKIA****MPLE');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-sec-'));
    try {
      fs.writeFileSync(path.join(tmp, '.env'), `TOKEN=${ghTok}\n`);
      const res = spawnSync(process.execPath, [binPath, '--cwd', tmp, '--scan-secrets', '--format', 'json', '--fail-on', 'high'], { encoding: 'utf8' });
      assert.equal(res.status, 1);
      assert.ok(!res.stdout.includes(ghTok));
      const reports = scanSecretsWorkspace(tmp);
      assert.equal(reports.length, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('OCI registry parser, Compose/CloudFormation IaC, sandbox probe & local server', () => {
  it('parses Docker Hub, org, and ghcr.io image references cleanly', () => {
    assert.deepEqual(parseImageRef('alpine:3.20'), { registry: 'registry-1.docker.io', repository: 'library/alpine', tag: '3.20' });
    assert.deepEqual(parseImageRef('ghcr.io/org/app:v2'), { registry: 'ghcr.io', repository: 'org/app', tag: 'v2' });
    assert.deepEqual(parseImageRef('nginx'), { registry: 'registry-1.docker.io', repository: 'library/nginx', tag: 'latest' });
  });

  it('flags Docker Compose and CloudFormation misconfigurations (PRL040)', () => {
    const compose = [
      'services:',
      '  web:',
      '    privileged: true',
      '    network_mode: host',
      '    volumes:',
      '      - /var/run/docker.sock:/var/run/docker.sock',
      '    ports:',
      '      - "0.0.0.0:5432:5432"',
    ].join('\n');
    assert.equal(scanComposeOrCloudFormation(compose, 'docker-compose.yml', 'compose').findings.length, 4);

    const cfn = [
      'AWSTemplateFormatVersion: "2010-09-09"',
      'Resources:',
      '  Bucket:',
      '    Type: AWS::S3::Bucket',
      '    Properties:',
      '      AccessControl: PublicRead',
      '      CidrIp: 0.0.0.0/0',
      '      StorageEncrypted: false',
    ].join('\n');
    assert.equal(scanComposeOrCloudFormation(cfn, 'template.yaml', 'cloudformation').findings.length, 3);
  });

  it('builds hardened trace sandbox args and parses PRLOCK_TRACE events', () => {
    const args = buildTraceSandboxArgs(rootDir, path.join(rootDir, 'src', 'sandbox-probe.cjs'), 'install.js');
    assert.ok(args.includes('--network=none'));
    assert.ok(args.includes('--read-only'));
    assert.ok(args.includes('/prlock-probe.cjs'));
    const events = parseBehaviorTrace('noise\nPRLOCK_TRACE:{"kind":"sensitive_file","detail":"readFileSync:/etc/passwd"}\nPRLOCK_TRACE:{"kind":"dns_lookup","detail":"evil.example"}');
    assert.equal(events.length, 2);
    assert.equal(events[0].kind, 'sensitive_file');
    assert.equal(events[1].kind, 'dns_lookup');
  });

  it('serves local loopback-only dashboard on 127.0.0.1 with /api/report and /api/rescan', async () => {
    let calls = 0;
    const { server, url } = await startLocalDashboard(
      () => {
        calls++;
        return [{ schemaVersion: 1, mode: 'audit', file: 'package-lock.json', ecosystem: 'npm', summary: { totalFindings: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, added: 0, removed: 0, upgraded: 0, downgraded: 0, modified: 0, duplicateAdded: 0, unchanged: 5 }, findings: [], changes: [] }];
      },
      { port: 0, version: '0.5.0' }
    );
    try {
      assert.ok(url.startsWith('http://127.0.0.1:'));
      const htmlRes = await fetch(url);
      assert.equal(htmlRes.status, 200);
      assert.ok((await htmlRes.text()).includes('Security audit report'));
      const apiRes = await fetch(`${url}/api/report`);
      assert.equal((await apiRes.json()).reports.length, 1);
      const rescanRes = await fetch(`${url}/api/rescan`, { method: 'POST' });
      assert.equal((await rescanRes.json()).ok, true);
      assert.equal(calls, 2);
    } finally {
      server.close();
    }
  });
});
