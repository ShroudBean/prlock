import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildCycloneDxSbom, buildPurl } from '../index.js';

describe('CycloneDX 1.5 SBOM generator', () => {
  it('builds spec-compliant purls for npm, scoped npm, cargo, and pypi', () => {
    assert.equal(buildPurl({ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }), 'pkg:npm/lodash@4.17.21');
    assert.equal(buildPurl({ ecosystem: 'pnpm', name: '@scope/pkg', version: '1.2.3' }), 'pkg:npm/%40scope/pkg@1.2.3');
    assert.equal(buildPurl({ ecosystem: 'yarn', name: 'chalk', version: '5.3.0' }), 'pkg:npm/chalk@5.3.0');
    assert.equal(buildPurl({ ecosystem: 'cargo', name: 'serde', version: '1.0.210' }), 'pkg:cargo/serde@1.0.210');
    assert.equal(buildPurl({ ecosystem: 'uv', name: 'My_Pkg', version: '0.5.0' }), 'pkg:pypi/my-pkg@0.5.0');
    assert.equal(buildPurl({ ecosystem: 'poetry', name: 'Requests', version: '2.32.3' }), 'pkg:pypi/requests@2.32.3');
    assert.equal(buildPurl({ ecosystem: 'go', name: 'github.com/gin-gonic/gin', version: 'v1.10.0' }), 'pkg:golang/github.com/gin-gonic/gin@v1.10.0');
  });

  it('emits valid CycloneDX 1.5 JSON with hashes, licenses, and enriched vulnerabilities', () => {
    const raw = buildCycloneDxSbom(
      [
        {
          packages: [
            {
              ecosystem: 'npm',
              name: 'lodash',
              version: '4.17.20',
              integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
              license: 'MIT',
              optional: false,
            },
          ],
          vulnerabilities: [
            {
              id: 'GHSA-1234',
              ecosystem: 'npm',
              packageName: 'lodash',
              version: '4.17.20',
              severity: 'critical',
              summary: 'Test vuln',
              kev: true,
              epss: 0.87,
              fixedVersion: '4.17.21',
            },
          ],
        },
      ],
      { version: '0.2.0' }
    );
    const bom = JSON.parse(raw);
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.5');
    assert.equal(bom.components.length, 1);
    assert.equal(bom.components[0].hashes[0].alg, 'SHA-512');
    assert.equal(bom.components[0].licenses[0].expression, 'MIT');
    assert.equal(bom.vulnerabilities.length, 1);
    assert.equal(bom.vulnerabilities[0].affects[0].ref, 'pkg:npm/lodash@4.17.20');
    assert.ok(bom.vulnerabilities[0].properties.some((p) => p.name === 'prlock:cisa-kev'));
    assert.ok(bom.vulnerabilities[0].properties.some((p) => p.name === 'prlock:epss'));
  });
});
