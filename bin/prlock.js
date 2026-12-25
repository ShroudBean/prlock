#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditLockfile,
  diffLockfiles,
  shouldFail,
} from '../src/analyze.js';
import { formatReport } from '../src/formatters.js';
import {
  discoverLockfiles,
  getChangedLockfiles,
  loadConfig,
  readFileAtRef,
  resolveGitRefs,
} from '../src/git.js';
import { detectEcosystem, parseLockfile } from '../src/parsers.js';

const VALID_FORMATS = new Set(['text', 'markdown', 'json', 'sarif']);
const VALID_FAIL_ON = new Set(['critical', 'high', 'medium', 'low', 'none']);

const pkgJsonPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
const VERSION = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')).version;

const HELP = `prlock v${VERSION} — Zero-dependency lockfile PR risk auditor

Usage:
  prlock [options] [lockfile...]
  prlock --base origin/main --head HEAD
  prlock --from old-package-lock.json --to new-package-lock.json
  prlock --audit [lockfile...]

Supported lockfiles:
  package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, Cargo.lock, uv.lock

Options:
  --base <ref>         Git base ref to compare against (auto-detected if omitted)
  --head <ref>         Git head ref (defaults to working tree or HEAD)
  --from <file>        Compare explicit base lockfile (no git required)
  --to <file>          Compare explicit target lockfile (no git required)
  --audit              Audit current lockfile(s) without diffing
  --format <fmt>       Output format: text | markdown | json | sarif (default: text)
  --output <file>      Write formatted report to a file instead of stdout
  --fail-on <sev>      Exit 1 on >= severity: critical | high | medium | low | none (default: high)
  --allow-host <host>  Additional allowed registry host (repeatable or comma-separated)
  --ignore <rule>      Ignore rule ID(s), e.g. PRL007,PRL009 (repeatable or comma-separated)
  --ignore-pkg <name>  Ignore package name(s) (repeatable or comma-separated)
  --config <file>      Path to config file (default: .prlockrc.json if present)
  --cwd <dir>          Working directory (default: current directory)
  --recursive          Discover lockfiles in subdirectories (for --audit)
  --no-color           Disable ANSI colors
  -h, --help           Show this help
  -v, --version        Show version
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
    format: null,
    output: null,
    failOn: null,
    allowHosts: [],
    ignoreRules: [],
    ignorePackages: [],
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
    else if (arg === '--recursive') opts.recursive = true;
    else if (arg === '--no-color') opts.color = false;
    else if (arg === '--base') { opts.base = requireValue(arg, i++); }
    else if (arg === '--head') { opts.head = requireValue(arg, i++); }
    else if (arg === '--from') { opts.from = requireValue(arg, i++); }
    else if (arg === '--to') { opts.to = requireValue(arg, i++); }
    else if (arg === '--format') { opts.format = requireValue(arg, i++); }
    else if (arg === '--output') { opts.output = requireValue(arg, i++); }
    else if (arg === '--fail-on') { opts.failOn = requireValue(arg, i++); }
    else if (arg === '--allow-host') { opts.allowHosts.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--ignore') { opts.ignoreRules.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--ignore-pkg') { opts.ignorePackages.push(...splitList(requireValue(arg, i++))); }
    else if (arg === '--config') { opts.config = requireValue(arg, i++); }
    else if (arg === '--cwd') { opts.cwd = path.resolve(requireValue(arg, i++)); }
    else if (arg === '--') { opts.files.push(...argv.slice(i + 1)); break; }
    else if (arg.startsWith('-')) throw new Error(`Unknown flag: ${arg}`);
    else opts.files.push(arg);
  }
  return opts;
}

function main() {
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
    throw new Error(`Invalid format "${format}". Expected: text, markdown, json, sarif`);
  }
  const failOn = opts.failOn ?? config.failOn ?? 'high';
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new Error(`Invalid --fail-on value "${failOn}". Expected: critical, high, medium, low, none`);
  }

  const analysisOpts = {
    allowedHosts: [...(config.allowedHosts ?? []), ...opts.allowHosts],
    ignoreRules: [...(config.ignoreRules ?? []), ...opts.ignoreRules],
    ignorePackages: [...(config.ignorePackages ?? []), ...opts.ignorePackages],
  };

  /** @type {Array<any>} */
  const reports = [];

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
    reports.push(
      diffLockfiles(before, after, {
        ...analysisOpts,
        file: opts.to,
        baseRef: opts.from,
        headRef: opts.to,
      })
    );
  } else if (opts.audit) {
    const targets = opts.files.length > 0
      ? opts.files
      : discoverLockfiles(opts.cwd, { recursive: opts.recursive });
    for (const rel of targets) {
      const full = path.resolve(opts.cwd, rel);
      const parsed = parseLockfile(fs.readFileSync(full, 'utf8'), rel);
      reports.push(auditLockfile(parsed, { ...analysisOpts, file: rel }));
    }
  } else {
    const refs = resolveGitRefs(opts.cwd, { base: opts.base, head: opts.head });
    if (!refs.isGitRepo || !refs.baseRef) {
      // Friendly guidance if run outside git or in a repo with a single commit and no changes
      const hint = !refs.isGitRepo
        ? 'Not inside a git repository. Use --from/--to or --audit.'
        : 'Could not determine a git base ref. Pass --base <ref>, --from/--to, or --audit.';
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

      reports.push(
        diffLockfiles(beforeParsed, afterParsed, {
          ...analysisOpts,
          file: rel,
          baseRef: refs.baseRef,
          headRef: refs.useWorkingTree ? 'worktree' : refs.headRef,
        })
      );
    }
  }

  const rendered = formatReport(reports, format, { color: opts.color, version: VERSION });
  if (opts.output) {
    const outPath = path.resolve(opts.cwd, opts.output);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${rendered}\n`, 'utf8');
  } else {
    process.stdout.write(`${rendered}\n`);
  }

  return shouldFail(reports, failOn) ? 1 : 0;
}

try {
  process.exitCode = main();
} catch (err) {
  process.stderr.write(`prlock error: ${err.message}\n`);
  process.exitCode = 2;
}
