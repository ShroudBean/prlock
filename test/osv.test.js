import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildOsvFindings,
  loadEpssFile,
  loadKevFile,
  loadOsvDatabase,
  queryOsvOffline,
  toOsvEcosystem,
  vulnAffectsPackage,
} from '../index.js';

describe('OSV-Scanner offline engine', () => {
  it('maps prlock ecosystems to OSV ecosystem identifiers', () => {
    assert.equal(toOsvEcosystem('npm'), 'npm');
    assert.equal(toOsvEcosystem('pnpm'), 'npm');
    assert.equal(toOsvEcosystem('cargo'), 'crates.io');
    assert.equal(toOsvEcosystem('uv'), 'PyPI');
  });

  it('matches SEMVER ranges, exact versions, and PEP 503 normalized PyPI names', () => {
    const lodashVuln = {
      id: 'GHSA-test-0001',
      aliases: ['CVE-2024-99999'],
      summary: 'Prototype pollution in lodash',
      database_specific: { severity: 'HIGH' },
      affected: [
        {
          package: { ecosystem: 'npm', name: 'lodash' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
        },
      ],
    };
    assert.equal(vulnAffectsPackage(lodashVuln, 'npm', 'lodash', '4.17.20'), true);
    assert.equal(vulnAffectsPackage(lodashVuln, 'npm', 'lodash', '4.17.21'), false);

    const pyVuln = {
      id: 'PYSEC-2025-1',
      affected: [
        {
          package: { ecosystem: 'PyPI', name: 'my_pkg' },
          versions: ['1.0.0'],
        },
      ],
    };
    assert.equal(vulnAffectsPackage(pyVuln, 'PyPI', 'My-Pkg', '1.0.0'), true);
    assert.equal(vulnAffectsPackage(pyVuln, 'PyPI', 'My-Pkg', '1.0.1'), false);
  });

  it('loads local OSV DB (file and dir), KEV JSON, and EPSS CSV/JSON, and elevates KEV & MAL-', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prlock-osv-'));
    try {
      const dbDir = path.join(tmp, 'db');
      fs.mkdirSync(dbDir);
      fs.writeFileSync(
        path.join(dbDir, 'cve.json'),
        JSON.stringify({
          id: 'GHSA-demo-cve',
          aliases: ['CVE-2025-12345'],
          summary: 'Moderate bug elevated by KEV',
          database_specific: { severity: 'MODERATE' },
          affected: [
            {
              package: { ecosystem: 'npm', name: 'demo-lib' },
              ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }],
            },
          ],
        })
      );
      fs.writeFileSync(
        path.join(dbDir, 'mal.json'),
        JSON.stringify([
          {
            id: 'MAL-2026-0001',
            summary: 'Credential stealer',
            affected: [{ package: { ecosystem: 'npm', name: 'evil-pkg' }, versions: ['0.1.0'] }],
          },
        ])
      );
      const kevPath = path.join(tmp, 'kev.json');
      fs.writeFileSync(
        kevPath,
        JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2025-12345' }] })
      );
      const epssCsvPath = path.join(tmp, 'epss.csv');
      fs.writeFileSync(epssCsvPath, '#model_version:v2025\ncve,epss,percentile\nCVE-2025-12345,0.942,0.991\n');

      const records = loadOsvDatabase(dbDir);
      assert.equal(records.length, 2);

      const entries = [
        { ecosystem: 'npm', name: 'demo-lib', version: '1.1.0', isLocal: false, location: 'node_modules/demo-lib' },
        { ecosystem: 'npm', name: 'evil-pkg', version: '0.1.0', isLocal: false, location: 'node_modules/evil-pkg' },
        { ecosystem: 'npm', name: 'clean-pkg', version: '2.0.0', isLocal: false, location: 'node_modules/clean-pkg' },
      ];
      const matches = queryOsvOffline(entries, records);
      const kevSet = loadKevFile(kevPath);
      const epssMap = loadEpssFile(epssCsvPath);

      const { findings, vulnerabilities } = buildOsvFindings(entries, matches, {
        file: 'package-lock.json',
        kevSet,
        epssMap,
      });

      assert.equal(findings.length, 2);
      assert.equal(vulnerabilities.length, 2);

      const cveFinding = findings.find((f) => f.ruleId === 'PRL013');
      assert.equal(cveFinding.severity, 'critical'); // elevated from medium by KEV
      assert.equal(cveFinding.kev, true);
      assert.equal(cveFinding.epss, 0.942);
      assert.equal(cveFinding.fixedVersion, '1.2.0');
      assert.ok(cveFinding.message.includes('CISA KEV'));
      assert.ok(cveFinding.message.includes('EPSS 94.2%'));

      const malFinding = findings.find((f) => f.ruleId === 'PRL012');
      assert.equal(malFinding.severity, 'critical');
      assert.equal(malFinding.packageName, 'evil-pkg');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
