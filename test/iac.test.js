import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { scanDockerfile, scanIacWorkspace, scanWorkflow } from '../index.js';

describe('IaC scanner — Dockerfile', () => {
  it('flags root user, unpinned image, curl|sh, secret ENV, and remote ADD, including multi-stage resets', () => {
    const df = [
      'FROM node:22-alpine AS builder',
      'USER node',
      'RUN curl -fsSL https://example.com/install.sh | sh',
      'FROM node:latest',
      'ENV API_KEY=supersecret',
      'ADD https://example.com/app.tar.gz /tmp/',
    ].join('\n');

    const report = scanDockerfile(df, 'Dockerfile');
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(rules.has('PRL020'), 'Final stage has no USER');
    assert.ok(rules.has('PRL021'), 'node:latest is unpinned');
    assert.ok(rules.has('PRL022'), 'curl | sh');
    assert.ok(rules.has('PRL023'), 'ENV API_KEY');
    assert.ok(rules.has('PRL024'), 'ADD remote URL');
  });

  it('passes hardened Dockerfile', () => {
    const df = [
      'FROM node:22.14.0-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      'WORKDIR /app',
      'USER node',
      'CMD ["node", "index.js"]',
    ].join('\n');
    const report = scanDockerfile(df, 'Dockerfile');
    assert.equal(report.findings.length, 0);
  });
});

describe('IaC scanner — GitHub Actions workflows', () => {
  it('flags mutable action refs, curl|sh, pull_request_target head checkout, and write-all', () => {
    const wf = [
      'name: Risky',
      'on: pull_request_target',
      'permissions: write-all',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: |',
      '          curl -sSL https://example.com/run.sh | bash',
      '      - uses: ./local-action',
      '      - uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1',
    ].join('\n');

    const report = scanWorkflow(wf, '.github/workflows/risky.yml');
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(rules.has('PRL025'));
    assert.ok(rules.has('PRL026'));
    assert.ok(rules.has('PRL027'));
    assert.ok(rules.has('PRL028'));
    assert.equal(report.findings.filter((f) => f.ruleId === 'PRL025').length, 1);
  });

  it('discovers files in workspace via scanIacWorkspace', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-iac-'));
    try {
      fs.mkdirSync(path.join(tmp, '.github', 'workflows'), { recursive: true });
      fs.writeFileSync(path.join(tmp, 'Dockerfile'), 'FROM ubuntu\n');
      fs.writeFileSync(path.join(tmp, '.github', 'workflows', 'ci.yml'), 'on: push\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n');
      const reports = scanIacWorkspace(tmp);
      assert.equal(reports.length, 2);
      assert.ok(reports.every((r) => r.findings.length >= 1));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
