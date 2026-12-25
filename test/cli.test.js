import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const binPath = path.join(rootDir, 'bin', 'prlock.js');
const fixturesDir = path.join(rootDir, 'test', 'fixtures');

function runCli(args, cwd = rootDir) {
  return spawnSync(process.execPath, [binPath, ...args], {
    cwd,
    encoding: 'utf8',
  });
}

describe('CLI integration', () => {
  it('supports --help and --version', () => {
    const h = runCli(['--help']);
    assert.equal(h.status, 0);
    assert.ok(h.stdout.includes('Usage:'));
    const v = runCli(['--version']);
    assert.equal(v.status, 0);
    assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+$/);
  });

  it('compares explicit --from/--to lockfiles and returns exit code 1 on high+ risk', () => {
    const res = runCli([
      '--from',
      path.join(fixturesDir, 'npm-before-package-lock.json'),
      '--to',
      path.join(fixturesDir, 'npm-after-package-lock.json'),
      '--format',
      'json',
    ]);
    assert.equal(res.status, 1);
    const json = JSON.parse(res.stdout);
    assert.equal(json.reports[0].ecosystem, 'npm');
    assert.ok(json.reports[0].summary.bySeverity.critical >= 1);
  });

  it('returns exit code 0 with --fail-on none and supports --output', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-out-'));
    try {
      const outFile = path.join(tmp, 'report.sarif');
      const res = runCli([
        '--from',
        path.join(fixturesDir, 'cargo-before-Cargo.lock'),
        '--to',
        path.join(fixturesDir, 'cargo-after-Cargo.lock'),
        '--format',
        'sarif',
        '--output',
        outFile,
        '--fail-on',
        'none',
      ]);
      assert.equal(res.status, 0);
      const sarif = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      assert.equal(sarif.version, '2.1.0');
      assert.ok(sarif.runs[0].results.length >= 2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('diffs git working tree automatically and respects .prlockrc.json', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-git-'));
    try {
      execFileSync('git', ['init', '-b', 'main'], { cwd: tmp });
      execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: tmp });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmp });
      fs.copyFileSync(
        path.join(fixturesDir, 'pnpm-before-pnpm-lock.yaml'),
        path.join(tmp, 'pnpm-lock.yaml')
      );
      execFileSync('git', ['add', 'pnpm-lock.yaml'], { cwd: tmp });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: tmp });

      // Modify lockfile in working tree
      fs.copyFileSync(
        path.join(fixturesDir, 'pnpm-after-pnpm-lock.yaml'),
        path.join(tmp, 'pnpm-lock.yaml')
      );

      const failRes = runCli(['--no-color'], tmp);
      assert.equal(failRes.status, 1);
      assert.ok(failRes.stdout.includes('PRL001'));

      // Silence all relevant findings via .prlockrc.json
      fs.writeFileSync(
        path.join(tmp, '.prlockrc.json'),
        JSON.stringify({ ignoreRules: ['PRL001', 'PRL002', 'PRL003', 'PRL004'] })
      );
      const passRes = runCli(['--no-color'], tmp);
      assert.equal(passRes.status, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('returns exit code 2 for invalid flags, missing config, or mismatched ecosystems', () => {
    assert.equal(runCli(['--wat']).status, 2);
    assert.equal(runCli(['--format', 'xml', '--audit']).status, 2);
    assert.equal(runCli(['--config', 'nope.json', '--audit']).status, 2);
    const mismatch = runCli([
      '--from',
      path.join(fixturesDir, 'cargo-before-Cargo.lock'),
      '--to',
      path.join(fixturesDir, 'npm-after-package-lock.json'),
    ]);
    assert.equal(mismatch.status, 2);
    assert.ok(mismatch.stderr.includes('Ecosystem mismatch'));
  });
});
