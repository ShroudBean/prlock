import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { LOCKFILE_PATTERNS } from './parsers.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__']);

function runGit(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  });
}

function isGitRepository(cwd) {
  try {
    return runGit(cwd, ['rev-parse', '--is-inside-work-tree']).trim() === 'true';
  } catch {
    return false;
  }
}

function refExists(cwd, ref) {
  try {
    runGit(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

/**
 * Read a file at a specific git ref; returns null if it did not exist at that ref.
 * @param {string} cwd
 * @param {string} ref
 * @param {string} filePath
 * @returns {string | null}
 */
export function readFileAtRef(cwd, ref, filePath) {
  const posixPath = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  try {
    return runGit(cwd, ['show', `${ref}:${posixPath}`]);
  } catch {
    return null;
  }
}

/**
 * List changed lockfiles between baseRef and either headRef or working tree.
 * @param {string} cwd
 * @param {string} baseRef
 * @param {string | null} headRef
 * @param {boolean} useWorkingTree
 * @returns {string[]}
 */
export function getChangedLockfiles(cwd, baseRef, headRef, useWorkingTree) {
  try {
    const args = useWorkingTree
      ? ['-c', 'core.quotepath=false', 'diff', '--name-only', '--diff-filter=ACMR', baseRef]
      : ['-c', 'core.quotepath=false', 'diff', '--name-only', '--diff-filter=ACMR', `${baseRef}...${headRef}`];
    const out = runGit(cwd, args);
    const set = new Set();
    for (const line of out.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed && LOCKFILE_PATTERNS.includes(path.basename(trimmed))) {
        set.add(trimmed);
      }
    }
    // Also include untracked lockfiles when checking working tree
    if (useWorkingTree) {
      const untracked = runGit(cwd, ['-c', 'core.quotepath=false', 'ls-files', '--others', '--exclude-standard']);
      for (const line of untracked.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed && LOCKFILE_PATTERNS.includes(path.basename(trimmed))) {
          set.add(trimmed);
        }
      }
    }
    return [...set].sort();
  } catch {
    return [];
  }
}

/**
 * Auto-select sensible git refs for local or CI usage.
 * - Explicit --base/--head wins.
 * - Otherwise, if working tree has modified lockfiles, diff HEAD -> working tree.
 * - Otherwise, compare default branch (origin/HEAD, origin/main, origin/master, main, master) -> HEAD.
 * @param {string} cwd
 * @param {{ base?: string | null, head?: string | null }} [options]
 */
export function resolveGitRefs(cwd, options = {}) {
  if (!isGitRepository(cwd)) {
    return { baseRef: null, headRef: null, useWorkingTree: false, isGitRepo: false };
  }

  if (options.base) {
    return {
      baseRef: options.base,
      headRef: options.head ?? null,
      useWorkingTree: !options.head,
      isGitRepo: true,
    };
  }

  // Prefer uncommitted lockfile changes when present locally
  if (refExists(cwd, 'HEAD')) {
    const dirty = getChangedLockfiles(cwd, 'HEAD', null, true);
    if (dirty.length > 0 && !options.head) {
      return { baseRef: 'HEAD', headRef: null, useWorkingTree: true, isGitRepo: true };
    }
  }

  const candidates = [];
  try {
    const originHead = runGit(cwd, ['symbolic-ref', '--short', 'refs/remotes/origin/HEAD']).trim();
    if (originHead) candidates.push(originHead);
  } catch {
    // ignore
  }
  candidates.push('origin/main', 'origin/master', 'main', 'master', 'HEAD~1');

  const currentBranch = (() => {
    try {
      return runGit(cwd, ['branch', '--show-current']).trim();
    } catch {
      return '';
    }
  })();

  for (const ref of candidates) {
    if (ref === currentBranch) continue;
    if (refExists(cwd, ref)) {
      return {
        baseRef: ref,
        headRef: options.head ?? 'HEAD',
        useWorkingTree: false,
        isGitRepo: true,
      };
    }
  }

  return { baseRef: null, headRef: null, useWorkingTree: false, isGitRepo: true };
}

/**
 * Discover supported lockfiles in a directory (optionally recursively).
 * @param {string} cwd
 * @param {{ recursive?: boolean }} [options]
 * @returns {string[]}
 */
export function discoverLockfiles(cwd, options = {}) {
  const results = [];
  const walk = (dir, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (ent.isFile() && LOCKFILE_PATTERNS.includes(ent.name)) {
        const rel = path.relative(cwd, path.join(dir, ent.name)).replace(/\\/g, '/');
        results.push(rel);
      } else if (options.recursive && ent.isDirectory() && depth < 5 && !SKIP_DIRS.has(ent.name)) {
        walk(path.join(dir, ent.name), depth + 1);
      }
    }
  };
  walk(cwd, 0);
  return results.sort();
}

/**
 * Load `.prlockrc.json` config if present.
 * @param {string} cwd
 * @param {string | null} [explicitPath]
 */
export function loadConfig(cwd, explicitPath = null) {
  const target = explicitPath
    ? path.resolve(cwd, explicitPath)
    : path.join(cwd, '.prlockrc.json');
  if (!fs.existsSync(target)) {
    if (explicitPath) {
      throw new Error(`Config file not found: ${explicitPath}`);
    }
    return {};
  }
  const raw = fs.readFileSync(target, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${target}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Config must be a JSON object: ${target}`);
  }
  return parsed;
}
