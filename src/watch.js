import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { applyPackageJsonFixes } from './reachability.js';

const WATCH_WORKFLOW_TEMPLATE = `name: prlock Continuous Security

on:
  pull_request:
  push:
    branches: [main, master]
  schedule:
    - cron: '0 6 * * *'
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: 22
      - name: Run prlock scan (SARIF + HTML + Fix Plan)
        run: |
          npx --yes prlock@latest --audit --all --online --scan-secrets --reachability \\
            --format sarif --output prlock.sarif --fix-plan prlock-fixes.json --fail-on none
          npx --yes prlock@latest --audit --all --online --scan-secrets \\
            --format html --output prlock-report.html --fail-on none
      - name: Upload SARIF to GitHub Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: prlock.sarif
      - name: Upload HTML dashboard and fix plan
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: prlock-security-report
          path: |
            prlock-report.html
            prlock-fixes.json
`;

/**
 * Write a scheduled continuous-monitoring GitHub Actions workflow (`.github/workflows/prlock-watch.yml`).
 * @param {string} cwd
 * @param {{ overwrite?: boolean }} [options]
 * @returns {string} Written relative path.
 */
export function scaffoldWatchWorkflow(cwd, options = {}) {
  const rel = path.posix.join('.github', 'workflows', 'prlock-watch.yml');
  const abs = path.join(cwd, '.github', 'workflows', 'prlock-watch.yml');
  if (fs.existsSync(abs) && !options.overwrite) {
    throw new Error(`Watch workflow already exists: ${rel} (pass --overwrite to replace)`);
  }
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, WATCH_WORKFLOW_TEMPLATE, 'utf8');
  return rel;
}

/**
 * Format a compact webhook alert payload compatible with Slack, Discord, or generic JSON endpoints.
 * @param {string} webhookUrl
 * @param {Array<any>} reports
 * @returns {Record<string, any>}
 */
export function buildWebhookPayload(webhookUrl, reports) {
  const totals = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const top = [];
  for (const r of reports) {
    for (const f of r.findings ?? []) {
      totals.total++;
      if (totals[f.severity] !== undefined) totals[f.severity]++;
      if (top.length < 5 && (f.severity === 'critical' || f.severity === 'high')) {
        top.push(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.packageName}: ${String(f.message).slice(0, 120)}`);
      }
    }
  }
  const summary =
    `prlock found ${totals.total} issue(s) ` +
    `(${totals.critical} critical, ${totals.high} high, ${totals.medium} medium, ${totals.low} low)` +
    (top.length > 0 ? `\n${top.map((l) => `- ${l}`).join('\n')}` : '');

  const host = (() => {
    try { return new URL(webhookUrl).hostname.toLowerCase(); } catch { return ''; }
  })();

  if (host.includes('discord.com') || host.includes('discordapp.com')) {
    return { content: summary.slice(0, 1900) };
  }
  if (host.includes('hooks.slack.com')) {
    return { text: summary };
  }
  return {
    tool: 'prlock',
    totals,
    text: summary,
    topFindings: top,
  };
}

/**
 * Send an opt-in webhook notification (Slack, Discord, or generic JSON receiver).
 * @param {string} webhookUrl
 * @param {Array<any>} reports
 */
export async function sendWebhookAlert(webhookUrl, reports) {
  const payload = buildWebhookPayload(webhookUrl, reports);
  const res = await fetch(webhookUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) {
    throw new Error(`Webhook returned HTTP ${res.status}`);
  }
  return payload;
}

function detectGitHubRepo(cwd) {
  if (process.env.GITHUB_REPOSITORY && process.env.GITHUB_REPOSITORY.includes('/')) {
    return process.env.GITHUB_REPOSITORY;
  }
  try {
    const url = execFileSync('git', ['remote', 'get-url', 'origin'], { cwd, encoding: 'utf8' }).trim();
    const m = url.match(/github\.com[:/]([^/\s]+\/[^/\s]+?)(?:\.git)?$/i);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

/**
 * Build Pull Request title and body markdown for an automated upgrade fix plan.
 * @param {{ upgrades: Array<any> }} plan
 * @param {string[]} updatedSpecs
 */
export function buildFixPrContent(plan, updatedSpecs) {
  const title = `chore(deps): apply ${updatedSpecs.length} prlock security upgrade(s)`;
  const rows = plan.upgrades
    .slice(0, 50)
    .map((u) => `| \`${u.packageName}\` | \`${u.fromVersion ?? '?'}\` -> \`${u.toVersion}\` | \`${u.advisories.join(', ') || 'n/a'}\` | \`${u.command}\` |`);
  const body = [
    'Automated dependency security upgrade generated by `prlock --open-fix-pr`.',
    '',
    '### Updated `package.json` specs',
    ...updatedSpecs.map((s) => `- \`${s}\``),
    '',
    '### Full upgrade plan',
    '| Package | Version | Advisories | Command |',
    '| :--- | :--- | :--- | :--- |',
    ...rows,
    '',
    'Please regenerate the lockfile (`npm install` / `pnpm install` / `yarn install`) and run CI before merging.',
  ].join('\n');
  return { title, body };
}

/**
 * Apply safe direct `package.json` upgrades on a new branch, commit, push, and open a GitHub PR
 * via the GitHub REST API (requires `GITHUB_TOKEN` or `GH_TOKEN`).
 * @param {string} cwd
 * @param {{ upgrades: Array<any> }} plan
 * @param {{ base?: string, branch?: string, dryRun?: boolean }} [options]
 */
export async function openFixPullRequest(cwd, plan, options = {}) {
  const branch = options.branch ?? `prlock/security-fixes-${new Date().toISOString().slice(0, 10)}`;
  const base = options.base ?? 'main';

  if (options.dryRun) {
    const plannedSpecs = plan.upgrades
      .filter((u) => ['npm', 'pnpm', 'yarn'].includes(u.ecosystem))
      .map((u) => `${u.packageName} -> ${u.toVersion}`);
    const { title, body } = buildFixPrContent(plan, plannedSpecs);
    return { created: false, dryRun: true, branch, base, title, body, updatedSpecs: plannedSpecs, url: null };
  }

  const updatedSpecs = applyPackageJsonFixes(cwd, plan);
  if (updatedSpecs.length === 0) {
    return { created: false, reason: 'No matching direct dependencies in package.json to upgrade.', url: null };
  }
  const { title, body } = buildFixPrContent(plan, updatedSpecs);

  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (!token) {
    throw new Error('Opening a Pull Request requires GITHUB_TOKEN or GH_TOKEN in environment.');
  }
  const repo = detectGitHubRepo(cwd);
  if (!repo) {
    throw new Error('Could not detect GitHub repository (set GITHUB_REPOSITORY or origin remote).');
  }

  execFileSync('git', ['checkout', '-B', branch], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  execFileSync('git', ['add', 'package.json'], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  execFileSync('git', ['commit', '-m', title], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  execFileSync('git', ['push', '-u', 'origin', branch], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });

  const res = await fetch(`https://api.github.com/repos/${repo}/pulls`, {
    method: 'POST',
    headers: {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      'user-agent': 'prlock',
    },
    body: JSON.stringify({ title, body, head: branch, base }),
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`GitHub PR creation failed (HTTP ${res.status}): ${errText.slice(0, 200)}`);
  }
  const pr = await res.json();
  return { created: true, branch, base, title, updatedSpecs, url: pr.html_url ?? null };
}
