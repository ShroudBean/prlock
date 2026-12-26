import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './analyze.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'target', 'dist', 'build', '.venv', 'venv',
  '__pycache__', '.next', 'coverage', 'vendor', 'test', 'tests', '__tests__', 'fixtures', 'testdata',
]);
const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.tar',
  '.gz', '.tgz', '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.wasm',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.pyc', '.class',
  '.svg', '.map', '.lock', '.sum', '.csv', '.tsv', '.snap',
]);
const MAX_FILES = 1500;
const MAX_BYTES = 512 * 1024;
const ANY_SECRET_HINT_RE = /(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-(?:proj-|ant-|[A-Za-z0-9_-]{32})|xox[baprs]-|(?:sk|rk)_live_|AIza|PRIVATE KEY)/;

const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'GitHub Token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b/g },
  { name: 'GitHub Fine-Grained PAT', re: /\bgithub_pat_[A-Za-z0-9_]{30,255}\b/g },
  { name: 'OpenAI API Key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { name: 'Anthropic API Key', re: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g },
  { name: 'Slack Token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { name: 'Stripe Live Secret Key', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
];

/**
 * Mask a detected secret value so it is never printed in plaintext.
 * @param {string} raw
 * @returns {string}
 */
export function maskSecret(raw) {
  const s = String(raw ?? '');
  if (s.includes('PRIVATE KEY')) return '-----BEGIN ***PRIVATE KEY***-----';
  if (s.length <= 10) return '****';
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

/**
 * Scan raw text content for leaked credentials (`PRL041`), always redacting matches.
 * @param {string} content
 * @param {string} file
 * @returns {Array<any>}
 */
function isPlaceholderSecret(raw) {
  if (raw.includes('PRIVATE KEY')) return false;
  // Strip common prefixes (sk-, sk-proj-, ghp_, etc.) before checking repeated-char dummies
  const body = raw.replace(/^(?:sk-(?:proj-|ant-|live-)?|rk_live_|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|ASIA|AIza)/, '');
  if (/^(.)\1{10,}$/i.test(body)) return true;
  if (/^(?:x{8,}|0{8,}|example|placeholder|changeme|your[_-]?key)/i.test(body)) return true;
  return false;
}

export function scanTextForSecrets(content, file) {
  if (!content || !ANY_SECRET_HINT_RE.test(content)) return [];
  const findings = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const rule = RULES.PRL041;
  const seen = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 4096) continue;
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      let m;
      while ((m = pat.re.exec(line)) !== null) {
        if (isPlaceholderSecret(m[0])) continue;
        const masked = maskSecret(m[0]);
        const key = `${pat.name}:${i + 1}:${masked}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          message: `${file}:${i + 1} appears to contain a hardcoded ${pat.name} (${masked}).`,
          hint: 'Revoke/rotate this credential immediately, move it to environment variables or a secret manager, and remove it from git history.',
          ecosystem: 'iac',
          file,
          packageName: path.basename(file),
          fromVersion: null,
          toVersion: `line ${i + 1}`,
          location: `line:${i + 1}`,
          resolved: null,
          line: i + 1,
        });
      }
    }
  }
  return findings;
}

/**
 * Recursively scan a workspace for leaked secrets (skips binaries, node_modules, .git, test fixtures).
 * @param {string} cwd
 * @param {{ ignoreRules?: string[] }} [options]
 * @returns {Array<any>} Report objects compatible with all prlock formatters.
 */
export function scanSecretsWorkspace(cwd, options = {}) {
  const ignoreRules = new Set((options.ignoreRules ?? []).map((r) => r.trim().toUpperCase()));
  if (ignoreRules.has('PRL041')) return [];
  const reports = [];
  let count = 0;

  const walk = (dir, depth) => {
    if (count >= MAX_FILES || depth > 6) return;
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (count >= MAX_FILES) return;
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(path.join(dir, ent.name), depth + 1);
        continue;
      }
      if (!ent.isFile()) continue;
      if (BINARY_EXTS.has(path.extname(ent.name).toLowerCase())) continue;
      const full = path.join(dir, ent.name);
      let stat;
      try { stat = fs.statSync(full); } catch { continue; }
      if (stat.size > MAX_BYTES || stat.size === 0) continue;
      let text;
      try { text = fs.readFileSync(full, 'utf8'); } catch { continue; }
      if (text.includes('\0')) continue;
      count++;
      const rel = path.relative(cwd, full).replace(/\\/g, '/');
      const findings = scanTextForSecrets(text, rel);
      if (findings.length > 0) {
        reports.push({
          schemaVersion: 1,
          mode: 'audit',
          file: rel,
          ecosystem: 'iac',
          summary: {
            totalFindings: findings.length,
            bySeverity: { critical: findings.length, high: 0, medium: 0, low: 0 },
            added: 0,
            removed: 0,
            upgraded: 0,
            downgraded: 0,
            modified: 0,
            duplicateAdded: 0,
            unchanged: 1,
          },
          findings,
          changes: [],
        });
      }
    }
  };
  walk(cwd, 0);
  return reports;
}
