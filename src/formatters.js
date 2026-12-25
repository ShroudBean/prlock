import { RULES, SEVERITIES } from './analyze.js';
import { formatHtml } from './html.js';
import { buildCycloneDxSbom } from './sbom.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  critical: '\x1b[1;31m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[36m',
  green: '\x1b[32m',
};

function paint(text, code, useColor) {
  return useColor ? `${code}${text}${ANSI.reset}` : text;
}

function escapeMd(text) {
  return String(text ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function sarifSecurityScore(severity) {
  if (severity === 'critical') return '9.5';
  if (severity === 'high') return '7.5';
  if (severity === 'medium') return '5.0';
  return '2.5';
}

/**
 * Format reports as concise human-readable terminal text.
 * @param {Array<any>} reports
 * @param {{ color?: boolean }} [options]
 * @returns {string}
 */
export function formatText(reports, options = {}) {
  const useColor =
    options.color ??
    (Boolean(process.stdout.isTTY) && !('NO_COLOR' in process.env));

  if (reports.length === 0) {
    return paint('prlock: no supported lockfiles changed or found.', ANSI.dim, useColor);
  }

  const lines = [];
  for (const report of reports) {
    const label = report.mode === 'audit' ? `${report.file} (audit)` : report.file;
    const refs =
      report.mode === 'diff' && report.baseRef
        ? ` [${report.baseRef} -> ${report.headRef ?? 'worktree'}]`
        : '';
    lines.push(`${paint(label, ANSI.bold, useColor)}${paint(refs, ANSI.dim, useColor)}`);

    const s = report.summary;
    if (report.mode === 'diff') {
      lines.push(
        `  Packages: +${s.added} added, -${s.removed} removed, ↑${s.upgraded} upgraded, ↓${s.downgraded} downgraded` +
          (s.duplicateAdded ? `, +${s.duplicateAdded} duplicate` : '') +
          (s.modified ? `, ~${s.modified} modified` : '') +
          `, ${s.unchanged} unchanged`
      );
    } else if (report.ecosystem === 'iac') {
      lines.push(`  Files scanned: ${s.unchanged}`);
    } else {
      lines.push(`  Packages scanned: ${s.unchanged}`);
    }

    if (report.findings.length === 0) {
      lines.push(`  ${paint('OK', ANSI.green, useColor)} No supply-chain risks detected.`);
      lines.push('');
      continue;
    }

    const counts = SEVERITIES.filter((sev) => s.bySeverity[sev] > 0)
      .map((sev) => `${s.bySeverity[sev]} ${sev}`)
      .join(', ');
    lines.push(`  Risks: ${s.totalFindings} (${counts})`);
    lines.push('');

    for (const f of report.findings) {
      const tag = paint(f.severity.toUpperCase().padEnd(8), ANSI[f.severity], useColor);
      lines.push(`  ${tag} ${paint(f.ruleId, ANSI.bold, useColor)}  ${f.message}`);
      lines.push(`           ${paint('Hint:', ANSI.dim, useColor)} ${f.hint}`);
    }
    lines.push('');
  }

  return lines.join('\n').trimEnd();
}

/**
 * Format reports as a crisp GitHub PR comment / Step Summary in Markdown.
 * @param {Array<any>} reports
 * @returns {string}
 */
export function formatMarkdown(reports) {
  if (reports.length === 0) {
    return '### prlock — No lockfile changes detected\n';
  }

  const lines = ['## prlock — Lockfile Risk Summary', ''];
  for (const report of reports) {
    const s = report.summary;
    const refs =
      report.mode === 'diff' && report.baseRef
        ? ` (\`${report.baseRef}\` → \`${report.headRef ?? 'worktree'}\`)`
        : report.mode === 'audit'
          ? ' (audit)'
          : '';
    lines.push(`### \`${report.file}\`${refs}`);
    lines.push('');

    if (report.mode === 'diff') {
      lines.push(
        '| Added | Removed | Upgraded | Downgraded | Modified | Duplicates | Risks |'
      );
      lines.push('| ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
      lines.push(
        `| ${s.added} | ${s.removed} | ${s.upgraded} | ${s.downgraded} | ${s.modified} | ${s.duplicateAdded} | ${s.totalFindings} |`
      );
      lines.push('');
    } else {
      lines.push(`Scanned **${s.unchanged}** packages — **${s.totalFindings}** findings.`);
      lines.push('');
    }

    if (report.findings.length === 0) {
      lines.push('No supply-chain risks detected.');
      lines.push('');
    } else {
      lines.push('| Severity | Rule | Package | Finding |');
      lines.push('| :--- | :--- | :--- | :--- |');
      for (const f of report.findings) {
        const ver = f.fromVersion && f.toVersion && f.fromVersion !== f.toVersion
          ? `\`${f.packageName}\` \`${f.fromVersion}\` → \`${f.toVersion}\``
          : `\`${f.packageName}@${f.toVersion ?? f.fromVersion ?? '?'}\``;
        lines.push(
          `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${escapeMd(ver)} | ${escapeMd(f.message)} |`
        );
      }
      lines.push('');
    }

    if (report.changes.length > 0) {
      const MAX_LISTED = 200;
      const shown = report.changes.slice(0, MAX_LISTED);
      lines.push(`<details><summary>Package changes (${report.changes.length})</summary>`);
      lines.push('');
      lines.push('| Change | Package | Version |');
      lines.push('| :--- | :--- | :--- |');
      for (const c of shown) {
        const ver =
          c.fromVersion && c.toVersion
            ? `${c.fromVersion} → ${c.toVersion}`
            : c.toVersion ?? c.fromVersion ?? '';
        lines.push(`| ${c.kind} | \`${escapeMd(c.name)}\` | \`${escapeMd(ver)}\` |`);
      }
      if (report.changes.length > MAX_LISTED) {
        lines.push('');
        lines.push(`_…and ${report.changes.length - MAX_LISTED} more._`);
      }
      lines.push('');
      lines.push('</details>');
      lines.push('');
    }
  }

  return lines.join('\n').trimEnd() + '\n';
}

/**
 * Format reports as stable versioned JSON.
 * @param {Array<any>} reports
 * @returns {string}
 */
export function formatJson(reports) {
  return JSON.stringify(
    {
      schemaVersion: 1,
      tool: 'prlock',
      reports,
    },
    null,
    2
  );
}

/**
 * Format reports as SARIF 2.1.0 for GitHub Code Scanning.
 * @param {Array<any>} reports
 * @param {{ version?: string }} [options]
 * @returns {string}
 */
export function formatSarif(reports, options = {}) {
  const version = options.version ?? '0.1.0';
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.title.replace(/\s+/g, ''),
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    defaultConfiguration: { level: sarifLevel(r.severity) },
    properties: {
      tags: ['security', 'supply-chain', 'lockfile'],
      'security-severity': sarifSecurityScore(r.severity),
    },
  }));

  const results = [];
  for (const report of reports) {
    for (const f of report.findings) {
      results.push({
        ruleId: f.ruleId,
        level: sarifLevel(f.severity),
        message: { text: `${f.message} ${f.hint}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: f.file.replace(/\\/g, '/') },
              region: { startLine: f.line ?? 1 },
            },
          },
        ],
        properties: {
          severity: f.severity,
          packageName: f.packageName,
          fromVersion: f.fromVersion,
          toVersion: f.toVersion,
          ecosystem: f.ecosystem,
        },
      });
    }
  }

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'prlock',
              version,
              informationUri: 'https://github.com/ShroudBean/prlock',
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2
  );
}

/**
 * @param {Array<any>} reports
 * @param {'text' | 'markdown' | 'json' | 'sarif' | 'cyclonedx' | 'html'} [format]
 * @param {{ color?: boolean, version?: string, sbomInputs?: Array<any> }} [options]
 * @returns {string}
 */
export function formatReport(reports, format = 'text', options = {}) {
  switch (format) {
    case 'markdown':
      return formatMarkdown(reports);
    case 'json':
      return formatJson(reports);
    case 'sarif':
      return formatSarif(reports, options);
    case 'cyclonedx':
      return buildCycloneDxSbom(options.sbomInputs ?? [], options);
    case 'html':
      return formatHtml(reports, options);
    case 'text':
    default:
      return formatText(reports, options);
  }
}
