import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './analyze.js';

/**
 * Detect whether Docker or Podman is installed locally.
 * @returns {'docker' | 'podman' | null}
 */
export function detectContainerRuntime() {
  for (const bin of ['docker', 'podman']) {
    try {
      execFileSync(bin, ['--version'], { stdio: 'ignore', timeout: 3000 });
      return bin;
    } catch {
      // not installed
    }
  }
  return null;
}

/**
 * Build hardened container CLI arguments for isolated offline dry-run inspection.
 * Never grants network access, host privileges, or write access to the mounted workspace.
 * @param {string} targetDir
 * @param {string} [image]
 * @returns {string[]}
 */
export function buildSandboxArgs(targetDir, image = 'node:22-alpine') {
  const absDir = path.resolve(targetDir);
  return [
    'run',
    '--rm',
    '--network=none',
    '--read-only',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=64',
    '--memory=256m',
    '--cpus=0.5',
    '--user=65534:65534',
    '-v', `${absDir}:/workspace:ro`,
    '-w', '/workspace',
    image,
    'npm', 'ci', '--dry-run', '--ignore-scripts', '--offline',
  ];
}

/**
 * Run an isolated offline container check when explicitly requested via `--sandbox`.
 * Requires Docker or Podman; never executes untrusted package scripts on the host.
 * @param {string} targetDir
 * @param {{ runtime?: 'docker' | 'podman' | null, image?: string }} [options]
 * @returns {{ available: boolean, runtime: string | null, passed: boolean, findings: Array<any>, message: string }}
 */
export function runSandboxCheck(targetDir, options = {}) {
  const runtime = options.runtime !== undefined ? options.runtime : detectContainerRuntime();
  if (!runtime) {
    return {
      available: false,
      runtime: null,
      passed: false,
      findings: [],
      message: 'Sandbox mode requires Docker or Podman installed locally; refusing to execute untrusted packages on the host.',
    };
  }
  const hasPkgJson = fs.existsSync(path.join(targetDir, 'package.json'));
  if (!hasPkgJson) {
    return {
      available: true,
      runtime,
      passed: true,
      findings: [],
      message: 'No package.json present for sandboxed npm check.',
    };
  }

  const args = buildSandboxArgs(targetDir, options.image);
  try {
    execFileSync(runtime, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
    return {
      available: true,
      runtime,
      passed: true,
      findings: [],
      message: `Isolated ${runtime} sandbox dry-run succeeded with network disabled and read-only workspace.`,
    };
  } catch (err) {
    const rule = RULES.PRL039;
    const detail = String(err.stderr || err.message || 'Sandbox execution failed').trim().slice(0, 200);
    return {
      available: true,
      runtime,
      passed: false,
      findings: [
        {
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          message: `Isolated ${runtime} sandbox check failed: ${detail}`,
          hint: 'Inspect lockfile consistency and lifecycle behavior inside an isolated VM before installing.',
          ecosystem: 'npm',
          file: 'package-lock.json',
          packageName: path.basename(targetDir),
          fromVersion: null,
          toVersion: null,
          location: null,
          resolved: null,
        },
      ],
      message: detail,
    };
  }
}
