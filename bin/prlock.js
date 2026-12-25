#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditLockfile,
  checkPolicyRisks,
  diffLockfiles,
  mergeFindingsIntoReport,
  shouldFail,
} from '../src/analyze.js';
import { checkTyposquats, scanInstalledPackages } from '../src/behavior.js';
import { formatReport } from '../src/formatters.js';
import {
  discoverLockfiles,
  getChangedLockfiles,
  loadConfig,
  readFileAtRef,
  resolveGitRefs,
} from '../src/git.js';
import { scanIacWorkspace } from '../src/iac.js';
import {
  buildOsvFindings,
  fetchEpssOnline,
  fetchKevOnline,
  loadEpssFile,
  loadKevFile,
  loadOsvDatabase,
  queryOsvOffline,
  queryOsvOnline,
} from '../src/osv.js';
import { detectEcosystem, parseLockfile } from '../src/parsers.js';
import { buildCycloneDxSbom } from '../src/sbom.js';

const VALID_FORMATS = new Set(['text', 'markdown', 'json', 'sarif', 'cyclonedx', 'html']);
const VALID_FAIL_ON = new Set(['critical', 'high', 'medium', 'low', 'none']);

const pkgJsonPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
const VERSION = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')).version;

const HELP = `prlock v${VERSION} — Zero-dependency, offline-first supply-chain security CLI

Combines lockfile PR diffing, lockfile-lint provenance policy, OSV/MAL/KEV/EPSS
vulnerability scanning, dependency-review license & deny gating, typosquat and
node_modules behavior analysis, Dockerfile/Actions IaC checks, and CycloneDX SBOMs.

Usage:
  prlock [options] [lockfile...]
  prlock --base origin/main --head HEAD
  prlock --from old-package-lock.json --to new-package-lock.json
  prlock --audit [lockfile...]
  prlock --scan-iac [--recursive]
  prlock --all [--online]

Supported lockfiles:
  package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock,
  Cargo.lock, uv.lock, poetry.lock, go.sum

Core options:
  --base <ref>             Git base ref to compare against (auto-detected if omitted)
  --head <ref>             Git head ref (defaults to working tree or HEAD)
  --from <file>            Compare explicit base lockfile (no git required)
  --to <file>              Compare explicit target lockfile (no git required)
  --audit                  Audit current lockfile(s) without diffing
  --all                    Enable lockfile + typosquat + --scan-code + --scan-iac (offline)
  --only-new               In diff mode, only check added/changed packages for OSV/license/code/typosquat
  --format <fmt>           Output: text | markdown | json | sarif | cyclonedx | html (default: text)
  --output <file>          Write formatted report to a file instead of stdout
  --sbom <file>            Also write a CycloneDX 1.5 SBOM JSON to <file>
  --fail-on <sev>          Exit 1 on >= severity: critical | high | medium | low | none (default: high)
  --config <file>          Path to config file (default: .prlockrc.json if present)
  --cwd <dir>              Working directory (default: current directory)
  --recursive              Discover lockfiles and Dockerfiles in subdirectories
  --no-color               Disable ANSI colors

Provenance & policy (lockfile-lint / dependency-review):
  --allow-host <host>      Additional allowed registry host (repeatable or comma-separated)
  --allowed-schemes <list> Restrict non-git URL schemes, e.g. https (repeatable or comma-separated)
  --strict-registry        Reject any registry host outside default + --allow-host
  --block-git              Flag all git dependencies (PRL004)
  --block-local            Flag all local path/workspace dependencies (PRL004)
  --deny-pkg <pat>         Deny package name or prefix glob, e.g. @evil/* (repeatable)
  --deny-license <spdx>    Deny SPDX license(s), e.g. GPL-3.0-only,AGPL-3.0-only (repeatable)
  --allow-license <spdx>   Allow only listed SPDX license(s), e.g. MIT,Apache-2.0,ISC (repeatable)
  --ignore <rule>          Ignore rule ID(s), e.g. PRL007,PRL009 (repeatable or comma-separated)
  --ignore-pkg <name>      Ignore package name(s) (repeatable or comma-separated)

Vulnerability & threat intelligence (OSV-Scanner / KEV / EPSS):
  --osv                    Query live api.osv.dev for CVEs & MAL- malware (opt-in network)
  --osv-db <path>          Scan offline against local OSV JSON file or directory
  --enrich                 Enrich CVEs with live CISA KEV & FIRST EPSS (opt-in network)
  --online                 Shorthand for --osv --enrich
  --kev-file <file>        Offline CISA KEV JSON file
  --epss-file <file>       Offline FIRST EPSS CSV or JSON file

Code behavior & IaC (Socket / Trivy):
  --typosquat              Check package names for typosquatting (auto-enabled with --all)
  --scan-code              Statically inspect installed JS, Python (.venv), and Cargo crate code
  --scan-iac               Scan Dockerfiles and .github/workflows/*.yml|yaml

  -h, --help               Show this help
  -v, --version            Show version
`;

function splitList(val) {
  return String(val)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseArgs(argv) {
  const opts = {
    base: null,
    head: null,
    from: null,
    to: null,
    audit: false,
    all: false,
    onlyNew: false,
    format: null,
    output: null,
    sbom: null,
    failOn: null,
    allowHosts: [],
    allowedSchemes: [],
    strictRegistry: false,
    blockGit: false,
    blockLocal: false,
    denyPackages: [],
    denyLicenses: [],
    allowLicenses: [],
    ignoreRules: [],
    ignorePackages: [],
    osv: false,
    osvDb: null,
    enrich: false,
    online: false,
    kevFile: null,
    epssFile: null,
    typosquat: false,
    scanCode: false,
    scanIac: false,
    config: null,
    cwd: process.cwd(),
    recursive: false,
    color: undefined,
    help: false,
    version: false,
    files: [],
  };

  const requireValue = (flag, i) => {
    const val = argv[i + 1];
    if (val === undefined) throw new Error(`Missing value for ${flag}`);
    return val;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--audit') opts.audit = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--only-new') opts.onlyNew = true;
    else if (arg === '--strict-registry') opts.strictRegistry = true;
    else if (arg === '--block-git') opts.blockGit = true;
    else if (arg === '--block-local') opts.blockLocal = true;
    else if (arg === '--osv') opts.osv = true;
    else if (arg === '--enrich') opts.enrich = true;
    else if (arg === '--online') { opts.online = true; opts.osv = true; opts.enrich = true; }
    else if (arg === '--typosquat') opts.typosquat = true;
    else if (arg === '--scan-code') opts.scanCode = true;
    else if (arg === '--scan-iac') opts.scanIac = true;
    else if (arg === '--recursive') opts.recursive = true;
    else if (arg === '--no-color') opts.color = false;
    else if (arg === '--base') { opts.base = requireValue(arg, i++); }
    else if (arg === '--head') { opts.head = requireValue(arg, i++); }
    else if (arg === '--from') { opts.from = requireValue(arg, i++); }
    else if (arg === '--to') { opts.to = requireValue(arg, i++); }
    else if (arg === '--format') { opts.format = requireValue(arg, i++); }
    else if (arg === '--output') { opts.output = requireValue(arg, i++); }
    else if (arg === '--sbom') { opts.sbom = requireValue(arg, i++); }
    else if (arg === '--fail-on') { opts.failOn = requireValue(arg, i++); }
    else if (arg === '--allow-host') { opts.allowHosts.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--allowed-schemes') { opts.allowedSchemes.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--deny-pkg') { opts.denyPackages.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--deny-license') { opts.denyLicenses.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--allow-license') { opts.allowLicenses.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--ignore') { opts.ignoreRules.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--ignore-pkg') { opts.ignorePackages.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--osv-db') { opts.osvDb = requireValue(arg, i++); }
    else if (arg === '--kev-file') { opts.kevFile = requireValue(arg, i++); }
    else if (arg === '--epss-file') { opts.epssFile = requireValue(arg, i++); }
    else if (arg === '--config') { opts.config = requireValue(arg, i++); }
    else if (arg === '--cwd') { opts.cwd = path.resolve(requireValue(arg, i++)); }
    else if (arg === '--') { opts.files.push(...argv.slice(i + 1)); break; }
    else if (arg.startsWith('-')) throw new Error(`Unknown flag: ${arg}`);
    else opts.files.push(arg);
  }
  return opts;
}

function selectTargetEntries(parsedPackages, report, onlyNew) {
  if (!onlyNew || report.mode !== 'diff') return parsedPackages;
  const changedKeys = new Set();
  for (const c of report.changes) {
    if (c.kind === 'removed') continue;
    changedKeys.add(`${c.name}@${c.toVersion}`);
  }
  return parsedPackages.filter((p) => changedKeys.has(`${p.name}@${p.version}`));
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const config = loadConfig(opts.cwd, opts.config);
  const format = opts.format ?? config.format ?? 'text';
  if (!VALID_FORMATS.has(format)) {
    throw new Error(`Invalid format "${format}". Expected: text, markdown, json, sarif, cyclonedx, html`);
  }
  const failOn = opts.failOn ?? config.failOn ?? 'high';
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new Error(`Invalid --fail-on value "${failOn}". Expected: critical, high, medium, low, none`);
  }

  const useOsv = opts.osv || config.osv === true;
  const osvDbPath = opts.osvDb ?? config.osvDb ?? null;
  const useEnrich = opts.enrich || config.enrich === true;
  const kevFilePath = opts.kevFile ?? config.kevFile ?? null;
  const epssFilePath = opts.epssFile ?? config.epssFile ?? null;
  const useTyposquat = opts.typosquat || opts.all || config.typosquat === true;
  const useScanCode = opts.scanCode || opts.all || config.scanCode === true;
  const useScanIac = opts.scanIac || opts.all || config.scanIac === true;
  const onlyNew = opts.onlyNew || config.onlyNew === true;

  const analysisOpts = {
    allowedHosts: [...(config.allowedHosts ?? []), ...opts.allowHosts],
    allowedSchemes: [...(config.allowedSchemes ?? []), ...opts.allowedSchemes],
    strictRegistry: opts.strictRegistry || config.strictRegistry === true,
    blockGit: opts.blockGit || config.blockGit === true,
    blockLocal: opts.blockLocal || config.blockLocal === true,
    denyPackages: [...(config.denyPackages ?? []), ...opts.denyPackages],
    denyLicenses: [...(config.denyLicenses ?? []), ...opts.denyLicenses],
    allowLicenses: [...(config.allowLicenses ?? []), ...opts.allowLicenses],
    ignoreRules: [...(config.ignoreRules ?? []), ...opts.ignoreRules],
    ignorePackages: [...(config.ignorePackages ?? []), ...opts.ignorePackages],
  };

  /** @type {Array<any>} */
  const reports = [];
  /** @type {Array<{ relPath: string, parsed: any, reportIndex: number, targetEntries: Array<any>, vulnerabilities: Array<any> }>} */
  const lockfileContexts = [];

  const standaloneIacOnly =
    useScanIac && !opts.all && !opts.audit && !opts.from && !opts.to && !opts.base && !opts.head && opts.files.length === 0;

  if (opts.from || opts.to) {
    if (!opts.from || !opts.to) {
      throw new Error('Both --from and --to are required for explicit file comparison.');
    }
    const fromPath = path.resolve(opts.cwd, opts.from);
    const toPath = path.resolve(opts.cwd, opts.to);
    const fromEco = detectEcosystem(fromPath);
    const toEco = detectEcosystem(toPath);
    if (fromEco && toEco && fromEco !== toEco) {
      throw new Error(`Ecosystem mismatch: "${opts.from}" is ${fromEco}, "${opts.to}" is ${toEco}.`);
    }
    const eco = toEco ?? fromEco;
    if (!eco) {
      throw new Error(`Could not detect lockfile ecosystem from "${opts.from}" or "${opts.to}".`);
    }
    const before = parseLockfile(fs.readFileSync(fromPath, 'utf8'), eco);
    const after = parseLockfile(fs.readFileSync(toPath, 'utf8'), eco);
    const report = diffLockfiles(before, after, {
      ...analysisOpts,
      file: opts.to,
      baseRef: opts.from,
      headRef: opts.to,
    });
    const idx = reports.push(report) - 1;
    lockfileContexts.push({
      relPath: opts.to,
      parsed: after,
      reportIndex: idx,
      targetEntries: selectTargetEntries(after.packages, report, onlyNew),
      vulnerabilities: [],
    });
  } else if (opts.audit || (opts.all && !opts.base && !opts.head && opts.files.length === 0)) {
    const refs = opts.all && !opts.audit ? resolveGitRefs(opts.cwd, {}) : null;
    if (refs && refs.isGitRepo && refs.baseRef && !opts.audit) {
      const targets = getChangedLockfiles(opts.cwd, refs.baseRef, refs.headRef, refs.useWorkingTree);
      for (const rel of targets) {
        const afterContent = refs.useWorkingTree
          ? fs.existsSync(path.resolve(opts.cwd, rel))
            ? fs.readFileSync(path.resolve(opts.cwd, rel), 'utf8')
            : null
          : readFileAtRef(opts.cwd, refs.headRef, rel);
        if (afterContent === null) continue;
        const beforeContent = readFileAtRef(opts.cwd, refs.baseRef, rel);
        const afterParsed = parseLockfile(afterContent, rel);
        const beforeParsed = beforeContent !== null
          ? parseLockfile(beforeContent, rel)
          : { ecosystem: afterParsed.ecosystem, lockfileVersion: null, packages: [] };
        const report = diffLockfiles(beforeParsed, afterParsed, {
          ...analysisOpts,
          file: rel,
          baseRef: refs.baseRef,
          headRef: refs.useWorkingTree ? 'worktree' : refs.headRef,
        });
        const idx = reports.push(report) - 1;
        lockfileContexts.push({
          relPath: rel,
          parsed: afterParsed,
          reportIndex: idx,
          targetEntries: selectTargetEntries(afterParsed.packages, report, onlyNew),
          vulnerabilities: [],
        });
      }
    } else {
      const targets = opts.files.length > 0
        ? opts.files
        : discoverLockfiles(opts.cwd, { recursive: opts.recursive });
      for (const rel of targets) {
        const full = path.resolve(opts.cwd, rel);
        const parsed = parseLockfile(fs.readFileSync(full, 'utf8'), rel);
        const report = auditLockfile(parsed, { ...analysisOpts, file: rel });
        const idx = reports.push(report) - 1;
        lockfileContexts.push({
          relPath: rel,
          parsed,
          reportIndex: idx,
          targetEntries: parsed.packages,
          vulnerabilities: [],
        });
      }
    }
  } else if (!standaloneIacOnly) {
    const refs = resolveGitRefs(opts.cwd, { base: opts.base, head: opts.head });
    if (!refs.isGitRepo || !refs.baseRef) {
      const hint = !refs.isGitRepo
        ? 'Not inside a git repository. Use --from/--to, --audit, --scan-iac, or --all.'
        : 'Could not determine a git base ref. Pass --base <ref>, --from/--to, --audit, or --scan-iac.';
      throw new Error(hint);
    }

    const targets = opts.files.length > 0
      ? opts.files
      : getChangedLockfiles(opts.cwd, refs.baseRef, refs.headRef, refs.useWorkingTree);

    for (const rel of targets) {
      const afterContent = refs.useWorkingTree
        ? fs.existsSync(path.resolve(opts.cwd, rel))
          ? fs.readFileSync(path.resolve(opts.cwd, rel), 'utf8')
          : null
        : readFileAtRef(opts.cwd, refs.headRef, rel);
      if (afterContent === null) continue;

      const beforeContent = readFileAtRef(opts.cwd, refs.baseRef, rel);
      const afterParsed = parseLockfile(afterContent, rel);
      const beforeParsed = beforeContent !== null
        ? parseLockfile(beforeContent, rel)
        : { ecosystem: afterParsed.ecosystem, lockfileVersion: null, packages: [] };

      const report = diffLockfiles(beforeParsed, afterParsed, {
        ...analysisOpts,
        file: rel,
        baseRef: refs.baseRef,
        headRef: refs.useWorkingTree ? 'worktree' : refs.headRef,
      });
      const idx = reports.push(report) - 1;
      lockfileContexts.push({
        relPath: rel,
        parsed: afterParsed,
        reportIndex: idx,
        targetEntries: selectTargetEntries(afterParsed.packages, report, onlyNew),
        vulnerabilities: [],
      });
    }
  }

  // Enrich with code behavior & license metadata, typosquats, policy gates
  for (const ctx of lockfileContexts) {
    const extraFindings = [];
    if (useScanCode) {
      const baseDir = path.dirname(path.resolve(opts.cwd, ctx.relPath));
      const scan = scanInstalledPackages(baseDir, ctx.targetEntries, ctx.relPath);
      extraFindings.push(...scan.findings);
      if (scan.licenses.size > 0) {
        for (const p of ctx.parsed.packages) {
          if (!p.license) {
            const lic = scan.licenses.get(`${p.name}@${p.version}`);
            if (lic) p.license = lic;
          }
        }
      }
    }
    if (useTyposquat) {
      extraFindings.push(...checkTyposquats(ctx.targetEntries, ctx.relPath));
    }
    extraFindings.push(...checkPolicyRisks(ctx.targetEntries, ctx.relPath, analysisOpts));
    if (extraFindings.length > 0) {
      reports[ctx.reportIndex] = mergeFindingsIntoReport(
        reports[ctx.reportIndex],
        extraFindings,
        analysisOpts
      );
    }
  }

  // OSV-Scanner (offline DB and/or opt-in online API) + optional KEV/EPSS enrichment
  if ((osvDbPath || useOsv) && lockfileContexts.length > 0) {
    const allEntries = lockfileContexts.flatMap((c) => c.targetEntries);
    const mergedMatches = new Map();

    if (osvDbPath) {
      const dbRecords = loadOsvDatabase(path.resolve(opts.cwd, osvDbPath));
      const offlineMatches = queryOsvOffline(allEntries, dbRecords);
      for (const [k, v] of offlineMatches.entries()) mergedMatches.set(k, v);
    }
    if (useOsv) {
      const onlineMatches = await queryOsvOnline(allEntries);
      for (const [k, v] of onlineMatches.entries()) {
        const prev = mergedMatches.get(k) ?? [];
        const byId = new Map(prev.map((x) => [x.id, x]));
        for (const item of v) byId.set(item.id, item);
        mergedMatches.set(k, [...byId.values()]);
      }
    }

    let kevSet = null;
    if (kevFilePath) {
      kevSet = loadKevFile(path.resolve(opts.cwd, kevFilePath));
    } else if (useEnrich) {
      kevSet = await fetchKevOnline();
    }

    let epssMap = null;
    if (epssFilePath) {
      epssMap = loadEpssFile(path.resolve(opts.cwd, epssFilePath));
    } else if (useEnrich) {
      const cveIds = new Set();
      for (const list of mergedMatches.values()) {
        for (const vuln of list) {
          if (typeof vuln.id === 'string' && /^CVE-\d{4}-\d+$/i.test(vuln.id)) {
            cveIds.add(vuln.id.toUpperCase());
          }
          if (Array.isArray(vuln.aliases)) {
            for (const a of vuln.aliases) {
              if (typeof a === 'string' && /^CVE-\d{4}-\d+$/i.test(a)) {
                cveIds.add(a.toUpperCase());
              }
            }
          }
        }
      }
      if (cveIds.size > 0) {
        epssMap = await fetchEpssOnline([...cveIds]);
      }
    }

    for (const ctx of lockfileContexts) {
      const { findings, vulnerabilities } = buildOsvFindings(ctx.targetEntries, mergedMatches, {
        file: ctx.relPath,
        kevSet,
        epssMap,
      });
      ctx.vulnerabilities = vulnerabilities;
      if (findings.length > 0) {
        reports[ctx.reportIndex] = mergeFindingsIntoReport(
          reports[ctx.reportIndex],
          findings,
          analysisOpts
        );
      }
    }
  }

  // IaC / CI hardening scan (Dockerfile + GitHub Actions workflows)
  if (useScanIac) {
    const iacReports = scanIacWorkspace(opts.cwd, {
      recursive: opts.recursive,
      ignoreRules: analysisOpts.ignoreRules,
    });
    reports.push(...iacReports);
  }

  const sbomInputs = lockfileContexts.map((c) => ({
    packages: c.parsed.packages,
    vulnerabilities: c.vulnerabilities,
  }));

  if (opts.sbom) {
    const sbomPath = path.resolve(opts.cwd, opts.sbom);
    fs.mkdirSync(path.dirname(sbomPath), { recursive: true });
    fs.writeFileSync(sbomPath, `${buildCycloneDxSbom(sbomInputs, { version: VERSION })}\n`, 'utf8');
  }

  const rendered = formatReport(reports, format, {
    color: opts.color,
    version: VERSION,
    sbomInputs,
  });
  if (opts.output) {
    const outPath = path.resolve(opts.cwd, opts.output);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${rendered}\n`, 'utf8');
  } else {
    process.stdout.write(`${rendered}\n`);
  }

  return shouldFail(reports, failOn) ? 1 : 0;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`prlock error: ${err.message}\n`);
    process.exitCode = 2;
  });
