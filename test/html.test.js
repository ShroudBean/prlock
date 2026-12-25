import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { formatHtml } from '../index.js';

describe('Standalone HTML report generator', () => {
  it('emits self-contained offline HTML with zero external refs and properly escaped untrusted content', () => {
    const html = formatHtml(
      [
        {
          schemaVersion: 1,
          mode: 'audit',
          file: 'package-lock.json',
          ecosystem: 'npm',
          summary: {
            totalFindings: 1,
            bySeverity: { critical: 1, high: 0, medium: 0, low: 0 },
            added: 0,
            removed: 0,
            upgraded: 0,
            downgraded: 0,
            modified: 0,
            duplicateAdded: 0,
            unchanged: 42,
          },
          findings: [
            {
              ruleId: 'PRL013',
              severity: 'critical',
              title: 'Known vulnerability (OSV/CVE)',
              packageName: '<script>alert(1)</script>',
              fromVersion: null,
              toVersion: '1.0.0',
              message: 'Evil </script><img src=x onerror=alert(1)> finding',
              hint: 'Upgrade safely.',
              ecosystem: 'npm',
              file: 'package-lock.json',
              kev: true,
              epss: 0.92,
              fixedVersion: '1.0.1',
              advisoryId: 'GHSA-test',
            },
          ],
          changes: [],
        },
      ],
      { version: '0.3.0' }
    );

    assert.ok(html.startsWith('<!doctype html>'));
    assert.ok(html.includes('Security audit report'));
    assert.ok(html.includes('id="prlock-data"'));
    // Must escape raw script breakout tags everywhere
    assert.ok(!html.includes('</script><img src=x'));
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('\\u003c/script\\u003e'));
    // Must have zero external CDN/font/script requests
    assert.ok(!/<link[^>]+href=["']https?:/i.test(html));
    assert.ok(!/<script[^>]+src=["']https?:/i.test(html));
  });
});
