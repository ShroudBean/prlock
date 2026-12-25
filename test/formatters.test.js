import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  diffLockfiles,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
  parseLockfile,
} from '../index.js';

const fixturesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const readFixture = (name) => fs.readFileSync(path.join(fixturesDir, name), 'utf8');

function sampleReport() {
  return diffLockfiles(
    parseLockfile(readFixture('npm-before-package-lock.json'), 'package-lock.json'),
    parseLockfile(readFixture('npm-after-package-lock.json'), 'package-lock.json'),
    { file: 'package-lock.json', baseRef: 'origin/main', headRef: 'HEAD' }
  );
}

describe('formatters', () => {
  it('renders readable plain text without ANSI codes when color=false', () => {
    const out = formatText([sampleReport()], { color: false });
    assert.ok(out.includes('package-lock.json [origin/main -> HEAD]'));
    assert.ok(out.includes('PRL001'));
    assert.ok(!out.includes('\x1b['));
  });

  it('renders markdown table with collapsible package changes', () => {
    const out = formatMarkdown([sampleReport()]);
    assert.ok(out.includes('## prlock — Lockfile Risk Summary'));
    assert.ok(out.includes('| Added | Removed | Upgraded | Downgraded | Modified | Duplicates | Risks |'));
    assert.ok(out.includes('| Severity | Rule | Package | Finding |'));
    assert.ok(out.includes('<details><summary>Package changes'));
    assert.ok(!out.includes('supersecretpass'));
  });

  it('renders versioned JSON schema', () => {
    const parsed = JSON.parse(formatJson([sampleReport()]));
    assert.equal(parsed.schemaVersion, 1);
    assert.equal(parsed.tool, 'prlock');
    assert.equal(parsed.reports.length, 1);
  });

  it('renders valid SARIF 2.1.0 with rules and locations', () => {
    const sarif = JSON.parse(formatSarif([sampleReport()], { version: '0.1.0' }));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, 'prlock');
    assert.ok(sarif.runs[0].tool.driver.rules.length >= 11);
    assert.ok(sarif.runs[0].results.length > 0);
    assert.equal(
      sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
      'package-lock.json'
    );
  });
});
