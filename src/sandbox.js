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
 * Parse `PRLOCK_TRACE:{...}` stderr lines emitted by `src/sandbox-probe.cjs` inside the container.
 * @param {string} stderrText
 * @returns {Array<{ kind: string, detail: string }>}
 */
export function parseBehaviorTrace(stderrText) {
  const events = [];
  for (const line of String(stderrText ?? '').split(/\r?\n/)) {
    const idx = line.indexOf('PRLOCK_TRACE:');
    if (idx < 0) continue;
    try {
      const ev = JSON.parse(line.slice(idx + 'PRLOCK_TRACE:'.length));
      if (ev && ev.kind) events.push({ kind: String(ev.kind), detail: String(ev.detail ?? '') });
    } catch {
      // ignore malformed trace line
    }
  }
  return events;
}

/**
 * Build hardened container CLI arguments for dynamic runtime tracing via `sandbox-probe.cjs`.
 * Strictly read-only workspace, zero network, dropped capabilities, unprivileged UID 65534.
 * @param {string} targetDir
 * @param {string} probePath
 * @param {string} scriptRelPath
 * @param {string} [image]
 * @returns {string[]}
 */
export function buildTraceSandboxArgs(targetDir, probePath, scriptRelPath, image = 'node:22-alpine') {
  const absDir = path.resolve(targetDir);
  const absProbe = path.resolve(probePath);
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
    '-v', `${absProbe}:/prlock-probe.cjs:ro`,
    '-w', '/workspace',
    image,
    'node', '--require', '/prlock-probe.cjs', scriptRelPath,
  ];
}

/**
 * Run an isolated offline container check when explicitly requested via `--sandbox`.
 * Requires Docker or Podman; never executes untrusted package scripts on the host.
 * @param {string} targetDir
 * @param {{ runtime?: 'docker' | 'podman' | null, image?: string, traceScript?: string | null, probePath?: string }} [options]
 * @returns {{ available: boolean, runtime: string | null, passed: boolean, findings: Array<any>, events: Array<any>, message: string }}
 */
export function runSandboxCheck(targetDir, options = {}) {
  const runtime = options.runtime !== undefined ? options.runtime : detectContainerRuntime();
  if (!runtime) {
    return {
      available: false,
      runtime: null,
      passed: false,
      findings: [],
      events: [],
      message: 'Sandbox mode requires Docker or Podman installed locally; refusing to execute untrusted packages on the host.',
    };
  }
  const hasPkgJson = fs.existsSync(path.join(targetDir, 'package.json'));
  if (!options.traceScript && !hasPkgJson) {
    return {
      available: true,
      runtime,
      passed: true,
      findings: [],
      events: [],
      message: 'No package.json present for sandboxed npm check.',
    };
  }

  const args = options.traceScript
    ? buildTraceSandboxArgs(targetDir, options.probePath ?? path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), 'sandbox-probe.cjs'), options.traceScript, options.image)
    : buildSandboxArgs(targetDir, options.image);
  const rule = RULES.PRL039;
  try {
    const res = execFileSync(runtime, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
    void res;
    return {
      available: true,
      runtime,
      passed: true,
      findings: [],
      events: [],
      message: `Isolated ${runtime} sandbox completed cleanly with network disabled and read-only workspace.`,
    };
  } catch (err) {
    const stderr = String(err.stderr || err.message || '');
    const events = parseBehaviorTrace(stderr);
    const findings = events.length > 0
      ? events.map((ev) => ({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          message: `Sandbox behavior trace detected ${ev.kind}: ${ev.detail}`,
          hint: 'Inspect this package immediately — it attempted restricted runtime activity inside an isolated container.',
          ecosystem: 'npm',
          file: options.traceScript ?? 'package-lock.json',
          packageName: path.basename(targetDir),
          fromVersion: null,
          toVersion: null,
          location: null,
          resolved: null,
        }))
      : [
          {
            ruleId: rule.id,
            severity: rule.severity,
            title: rule.title,
            message: `Isolated ${runtime} sandbox check failed: ${stderr.trim().slice(0, 200)}`,
            hint: 'Inspect lockfile consistency and lifecycle behavior inside an isolated VM before installing.',
            ecosystem: 'npm',
            file: options.traceScript ?? 'package-lock.json',
            packageName: path.basename(targetDir),
            fromVersion: null,
            toVersion: null,
            location: null,
            resolved: null,
          },
        ];
    return {
      available: true,
      runtime,
      passed: false,
      findings,
      events,
      message: stderr.trim().slice(0, 200),
    };
  }
}
