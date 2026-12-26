import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'target', 'dist', 'build', '.venv', 'venv',
  '__pycache__', '.next', 'coverage', 'vendor',
]);

const SOURCE_EXTS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.go', '.rs']);
const MAX_SOURCE_FILES = 600;
const MAX_SOURCE_BYTES = 256 * 1024;

function extractGoImports(text) {
  // Strip block and line comments so commented-out imports aren't counted
  const cleaned = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const imports = [];
  // Multi-line `import ( ... )` blocks
  for (const block of cleaned.matchAll(/\bimport\s*\(([\s\S]*?)\)/g)) {
    for (const line of block[1].split(/\r?\n/)) {
      const m = line.match(/^\s*(?:[a-zA-Z0-9_.]+\s+)?["`]([a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+\/[^"`\s]+)["`]/);
      if (m) imports.push(m[1]);
    }
  }
  // Single-line `import [alias] "path"`
  for (const m of cleaned.matchAll(/^\s*import\s+(?:[a-zA-Z0-9_.]+\s+)?["`]([a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+\/[^"`\s]+)["`]/gm)) {
    imports.push(m[1]);
  }
  return imports;
}

function normalizeJsSpec(spec) {
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('node:')) return null;
  if (spec.startsWith('@')) {
    const parts = spec.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : spec;
  }
  return spec.split('/')[0];
}

/**
 * Scan repository source files for direct package imports across JS/TS, Python, Go, and Rust.
 * @param {string} cwd
 * @returns {Set<string>} Set of normalized imported package identifiers.
 */
export function collectImportedPackages(cwd) {
  const imported = new Set();
  let scanned = 0;

  const walk = (dir, depth) => {
    if (scanned >= MAX_SOURCE_FILES || depth > 8) return;
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (scanned >= MAX_SOURCE_FILES) return;
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(path.join(dir, ent.name), depth + 1);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!SOURCE_EXTS.has(ext)) continue;
      const full = path.join(dir, ent.name);
      let text;
      try {
        if (fs.statSync(full).size > MAX_SOURCE_BYTES) continue;
        text = fs.readFileSync(full, 'utf8');
      } catch {
        continue;
      }
      scanned++;

      if (ext === '.py') {
        for (const m of text.matchAll(/^\s*(?:from\s+([a-zA-Z0-9_]+)|import\s+([a-zA-Z0-9_]+))/gm)) {
          const name = (m[1] ?? m[2]).toLowerCase().replace(/[-_.]+/g, '-');
          imported.add(`py:${name}`);
        }
      } else if (ext === '.go') {
        for (const mod of extractGoImports(text)) {
          imported.add(`go:${mod}`);
        }
      } else if (ext === '.rs') {
        for (const m of text.matchAll(/^\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([a-zA-Z0-9_]+)/gm)) {
          imported.add(`rs:${m[1].toLowerCase().replace(/_/g, '-')}`);
        }
      } else {
        for (const m of text.matchAll(/(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)['"]([^'"]+)['"]/g)) {
          const pkg = normalizeJsSpec(m[1]);
          if (pkg) imported.add(`js:${pkg}`);
        }
      }
    }
  };
  walk(cwd, 0);
  return imported;
}

/**
 * Determine reachability of a lockfile package entry against imported source packages.
 * @param {any} entry
 * @param {Set<string>} imported
 * @returns {'direct' | 'transitive' | 'unused'}
 */
export function classifyReachability(entry, imported) {
  if (entry.ecosystem === 'npm' || entry.ecosystem === 'pnpm' || entry.ecosystem === 'yarn') {
    if (imported.has(`js:${entry.name}`)) return 'direct';
    return 'transitive';
  }
  if (entry.ecosystem === 'uv' || entry.ecosystem === 'poetry') {
    const norm = entry.name.toLowerCase().replace(/[-_.]+/g, '-');
    if (imported.has(`py:${norm}`)) return 'direct';
    return 'transitive';
  }
  if (entry.ecosystem === 'cargo') {
    const norm = entry.name.toLowerCase().replace(/_/g, '-');
    if (imported.has(`rs:${norm}`)) return 'direct';
    return 'transitive';
  }
  if (entry.ecosystem === 'go') {
    for (const imp of imported) {
      if (imp.startsWith('go:')) {
        const mod = imp.slice(3);
        if (mod === entry.name || mod.startsWith(`${entry.name}/`)) return 'direct';
      }
    }
    return 'transitive';
  }
  return 'unused';
}

function fixCommandFor(ecosystem, pkgName, fixedVersion) {
  if (ecosystem === 'npm') return `npm install ${pkgName}@${fixedVersion}`;
  if (ecosystem === 'pnpm') return `pnpm up ${pkgName}@${fixedVersion}`;
  if (ecosystem === 'yarn') return `yarn up ${pkgName}@${fixedVersion}`;
  if (ecosystem === 'cargo') return `cargo update -p ${pkgName} --precise ${fixedVersion}`;
  if (ecosystem === 'uv') return `uv add "${pkgName}>=${fixedVersion}"`;
  if (ecosystem === 'poetry') return `poetry add "${pkgName}>=${fixedVersion}"`;
  if (ecosystem === 'go') return `go get ${pkgName}@${fixedVersion}`;
  return null;
}

/**
 * Build an actionable remediation / auto-fix plan from reports with `fixedVersion`.
 * @param {Array<any>} reports
 * @returns {{ count: number, upgrades: Array<{ ecosystem: string, packageName: string, fromVersion: string | null, toVersion: string, command: string, advisories: string[], file: string }> }}
 */
export function buildFixPlan(reports) {
  const byPkg = new Map();
  for (const r of reports) {
    for (const f of r.findings ?? []) {
      if (!f.fixedVersion || !f.packageName) continue;
      const key = `${f.ecosystem}:${f.packageName}`;
      const prev = byPkg.get(key);
      if (!prev) {
        const cmd = fixCommandFor(f.ecosystem, f.packageName, f.fixedVersion);
        if (!cmd) continue;
        byPkg.set(key, {
          ecosystem: f.ecosystem,
          packageName: f.packageName,
          fromVersion: f.toVersion ?? f.fromVersion ?? null,
          toVersion: f.fixedVersion,
          command: cmd,
          advisories: f.advisoryId ? [f.advisoryId] : [],
          file: f.file ?? r.file,
        });
      } else {
        if (f.advisoryId && !prev.advisories.includes(f.advisoryId)) {
          prev.advisories.push(f.advisoryId);
        }
      }
    }
  }
  const upgrades = [...byPkg.values()].sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.packageName.localeCompare(b.packageName));
  return { count: upgrades.length, upgrades };
}

/**
 * Apply safe exact upgrades directly to `package.json` (only for declared direct dependencies).
 * Never runs package manager installs automatically.
 * @param {string} cwd
 * @param {{ upgrades: Array<any> }} plan
 * @returns {string[]} List of updated dependency specs.
 */
export function applyPackageJsonFixes(cwd, plan) {
  const pkgPath = path.join(cwd, 'package.json');
  if (!fs.existsSync(pkgPath)) return [];
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const updated = [];
  for (const up of plan.upgrades) {
    if (!['npm', 'pnpm', 'yarn'].includes(up.ecosystem)) continue;
    for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      if (pkg[sec] && Object.hasOwn(pkg[sec], up.packageName)) {
        const oldSpec = pkg[sec][up.packageName];
        const prefix = String(oldSpec).startsWith('~') ? '~' : String(oldSpec).startsWith('^') ? '^' : '';
        pkg[sec][up.packageName] = `${prefix}${up.toVersion}`;
        updated.push(`${up.packageName}: ${oldSpec} -> ${prefix}${up.toVersion}`);
      }
    }
  }
  if (updated.length > 0) {
    fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, 'utf8');
  }
  return updated;
}

const COMPLIANCE_MAPS = Object.freeze({
  soc2: {
    name: 'SOC 2 Trust Services Criteria',
    controls: [
      { id: 'CC7.1', title: 'Vulnerability monitoring & detection', rules: ['PRL012', 'PRL013', 'PRL034', 'PRL035'] },
      { id: 'CC8.1', title: 'Change management & integrity', rules: ['PRL001', 'PRL003', 'PRL005', 'PRL006', 'PRL007', 'PRL008', 'PRL010', 'PRL025'] },
      { id: 'CC6.1', title: 'Logical access & credential protection', rules: ['PRL011', 'PRL016', 'PRL023', 'PRL027', 'PRL028', 'PRL036', 'PRL037'] },
      { id: 'CC9.2', title: 'Vendor & supply-chain risk', rules: ['PRL002', 'PRL004', 'PRL014', 'PRL015', 'PRL017', 'PRL018', 'PRL019', 'PRL029', 'PRL030', 'PRL031', 'PRL032', 'PRL033', 'PRL039'] },
    ],
  },
  iso27001: {
    name: 'ISO/IEC 27001:2022 Annex A',
    controls: [
      { id: 'A.8.8', title: 'Management of technical vulnerabilities', rules: ['PRL012', 'PRL013', 'PRL034'] },
      { id: 'A.8.25', title: 'Secure development lifecycle', rules: ['PRL001', 'PRL002', 'PRL005', 'PRL008', 'PRL010', 'PRL020', 'PRL021', 'PRL022', 'PRL024', 'PRL025', 'PRL026', 'PRL036', 'PRL037', 'PRL038'] },
      { id: 'A.8.28', title: 'Secure coding & anti-tampering', rules: ['PRL011', 'PRL015', 'PRL016', 'PRL017', 'PRL018', 'PRL023', 'PRL027', 'PRL030', 'PRL031', 'PRL032', 'PRL033', 'PRL039'] },
      { id: 'A.5.19', title: 'Supplier relationship security', rules: ['PRL003', 'PRL004', 'PRL006', 'PRL007', 'PRL009', 'PRL014', 'PRL019', 'PRL028', 'PRL029', 'PRL035'] },
    ],
  },
  nist: {
    name: 'NIST SSDF (SP 800-218)',
    controls: [
      { id: 'PO.3', title: 'Tooling & automated verification', rules: ['PRL025', 'PRL026', 'PRL027', 'PRL028', 'PRL036', 'PRL037', 'PRL038'] },
      { id: 'PW.4', title: 'Reuse well-secured third-party software', rules: ['PRL001', 'PRL002', 'PRL003', 'PRL004', 'PRL005', 'PRL008', 'PRL010', 'PRL014', 'PRL019', 'PRL029', 'PRL034', 'PRL035'] },
      { id: 'RV.1', title: 'Identify & confirm vulnerabilities', rules: ['PRL012', 'PRL013', 'PRL015', 'PRL016', 'PRL017', 'PRL018', 'PRL030', 'PRL031', 'PRL032', 'PRL033', 'PRL039'] },
      { id: 'PS.1', title: 'Protect code & credentials', rules: ['PRL011', 'PRL020', 'PRL021', 'PRL022', 'PRL023', 'PRL024'] },
    ],
  },
});

/**
 * Generate a compliance control mapping summary for `soc2`, `iso27001`, or `nist`.
 * @param {Array<any>} reports
 * @param {'soc2' | 'iso27001' | 'nist'} framework
 */
export function buildComplianceReport(reports, framework) {
  const key = String(framework ?? '').toLowerCase();
  const def = COMPLIANCE_MAPS[key];
  if (!def) {
    throw new Error(`Invalid compliance framework "${framework}". Expected: soc2, iso27001, nist`);
  }
  const allFindings = reports.flatMap((r) => r.findings ?? []);
  const controls = def.controls.map((c) => {
    const ruleSet = new Set(c.rules);
    const matched = allFindings.filter((f) => ruleSet.has(f.ruleId));
    return {
      id: c.id,
      title: c.title,
      status: matched.length === 0 ? 'pass' : 'fail',
      findingCount: matched.length,
      rulesTriggered: [...new Set(matched.map((f) => f.ruleId))].sort(),
    };
  });
  return {
    framework: key,
    name: def.name,
    overallStatus: controls.every((c) => c.status === 'pass') ? 'pass' : 'fail',
    controls,
  };
}
