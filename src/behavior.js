import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './analyze.js';

const POPULAR_PACKAGES = Object.freeze({
  npm: [
    'lodash', 'express', 'react', 'react-dom', 'axios', 'chalk', 'commander', 'debug',
    'dotenv', 'eslint', 'prettier', 'typescript', 'webpack', 'vite', 'rollup', 'esbuild',
    'next', 'vue', 'angular', 'jquery', 'moment', 'dayjs', 'semver', 'uuid', 'yargs',
    'inquirer', 'minimist', 'mkdirp', 'rimraf', 'glob', 'cross-env', 'nodemon', 'tslib',
    'rxjs', 'zod', 'joi', 'yup', 'bcrypt', 'jsonwebtoken', 'mongoose', 'sequelize',
    'prisma', 'redis', 'stripe', 'socket.io', 'fastify', 'koa', 'body-parser', 'cors',
    'helmet', 'winston', 'pino', 'mocha', 'jest', 'vitest', 'cypress', 'playwright',
    'puppeteer', 'cheerio', 'graphql', 'apollo-server', 'nodemailer', 'sharp', 'multer',
    'superagent', 'got', 'undici', 'node-fetch', 'request', 'tar', 'jszip', 'archiver',
    'colors', 'colord', 'ora', 'execa', 'which', 'picocolors', 'postcss', 'tailwindcss', 'sass',
    'gaxios', 'enquirer', 'react-dnd',
  ],
  cargo: [
    'serde', 'serde_json', 'tokio', 'clap', 'reqwest', 'hyper', 'axum', 'actix-web',
    'anyhow', 'thiserror', 'tracing', 'chrono', 'rand', 'regex', 'rayon', 'bytes',
    'futures', 'async-trait', 'sqlx', 'diesel', 'tonic', 'prost', 'openssl', 'rustls',
    'ring', 'sha2', 'hmac', 'base64', 'uuid', 'log', 'env_logger', 'itertools', 'once_cell',
    'lazy_static', 'bitflags', 'nom', 'pest', 'syn', 'quote', 'proc-macro2', 'bindgen',
    'crossbeam', 'parking_lot', 'dashmap', 'indexmap', 'url', 'http', 'tower', 'warp',
  ],
  uv: [
    'requests', 'urllib3', 'numpy', 'pandas', 'scipy', 'matplotlib', 'scikit-learn',
    'torch', 'tensorflow', 'django', 'flask', 'fastapi', 'uvicorn', 'pydantic',
    'sqlalchemy', 'psycopg', 'psycopg2', 'boto3', 'botocore', 'certifi', 'cryptography', 'pyyaml',
    'jinja2', 'click', 'typer', 'rich', 'httpx', 'httpx2', 'aiohttp', 'pytest', 'black', 'ruff',
    'mypy', 'pillow', 'beautifulsoup4', 'lxml', 'selenium', 'playwright', 'celery',
    'redis', 'pymongo', 'paramiko', 'pyjwt', 'dotenv', 'python-dotenv', 'packaging',
    'setuptools', 'wheel', 'pip', 'colorama', 'tqdm', 'dateutil', 'python-dateutil',
    'six', 'attrs', 'cattrs', 'charset-normalizer', 'idna', 'openai', 'anthropic',
  ],
});

const LIFECYCLE_KEYS = ['preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall'];
const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);
const MAX_FILES_PER_PKG = 30;
const MAX_FILE_BYTES = 256 * 1024;

const SUSPICIOUS_SCRIPT_PATTERNS = [
  { re: /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sh|bash|zsh|dash)\b/i, label: 'remote script piped to shell' },
  { re: /\bpowershell(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand|downloadstring|iex\b)/i, label: 'encoded or download-exec PowerShell' },
  { re: /\bcertutil\b[^\n]*-urlcache/i, label: 'certutil remote download' },
  { re: /\bnode\s+(?:-e|--eval)\s+["'][^"']*(?:require\s*\(\s*['"](?:https?|net|child_process|dns)['"]\)|fetch\s*\(|Buffer\.from)/i, label: 'inline node -e network/exec payload' },
  { re: /(?:\.ssh|\.aws|\.npmrc|\.pypirc|id_rsa|keychain)/i, label: 'credential file path access in install script' },
  { re: /\bbase64\s+(?:-d|--decode)\b[^|;&\n]*\|\s*(?:sh|bash|node|python)/i, label: 'base64 payload piped to interpreter' },
];

const SENSITIVE_SOURCE_RE = /(?:JSON\.stringify|Object\.(?:keys|entries|values))\s*\(\s*process\.env\s*\)|process\.env\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|AUTH|CREDENTIAL|COOKIE)\b|(?:\.ssh|\.aws|\.npmrc|\.pypirc|id_rsa|credentials\.json|login data|keychain|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i;
const NETWORK_SINK_RE = /\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|\bnet\.(?:connect|createConnection|Socket)\b|\bdns\.(?:resolve|lookup)\b|\bdgram\.createSocket\b|\baxios\.(?:post|put|get|request)\s*\(|\bXMLHttpRequest\b|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/i;
const DYNAMIC_EXEC_RE = /\beval\s*\(|\bnew\s+Function\s*\(/;
const OBFUSCATION_DECODE_RE = /Buffer\.from\s*\([^)]*['"]base64['"]\)|\batob\s*\(|String\.fromCharCode\s*\(/;
// Flag 8+ consecutive \xNN escapes or 12+ ASCII-range \u00XX escapes (avoids Unicode regex tables in Prettier/Acorn)
const HEX_BLOB_RE = /(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u00[2-7][0-9a-fA-F]){12,}/;
const RAW_IPV4_URL_RE = /\bhttps?:\/\/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?(?:\/|['"`\s]|$)/gi;
const WEBHOOK_EXFIL_RE = /\bhttps?:\/\/(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot|pastebin\.com\/raw|webhook\.site|requestbin|oastify\.com|burpcollaborator\.net)/i;

function isPrivateOrLocalIp(a, b) {
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

/**
 * Optimal string alignment (Damerau-Levenshtein) distance.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = val;
    }
  }
  return dp[m][n];
}

function normalizeEcoGroup(ecosystem) {
  if (ecosystem === 'pnpm') return 'npm';
  return ecosystem;
}

/**
 * Check a package name against popular target packages for probable typosquatting.
 * @param {string} name
 * @param {string} ecosystem
 * @returns {string | null} Suspected target package name, or null.
 */
export function detectTyposquat(name, ecosystem) {
  if (!name || typeof name !== 'string') return null;
  // Skip scoped packages (e.g. @types/lodash, @acme/express) to avoid false positives
  if (name.startsWith('@')) return null;

  const group = normalizeEcoGroup(ecosystem);
  const targets = POPULAR_PACKAGES[group];
  if (!targets) return null;

  const lower = name.toLowerCase();
  if (targets.includes(lower)) return null;

  const canon = lower.replace(/[-_.]+/g, '');
  for (const target of targets) {
    // Separator swap (e.g. "react_dom" vs "react-dom", "serde-json" vs "serde_json")
    const targetCanon = target.replace(/[-_.]+/g, '');
    if (canon === targetCanon && lower !== target) {
      return target;
    }
    if (target.length < 5 || lower.length < 4) continue;
    if (Math.abs(lower.length - target.length) > 2) continue;

    const maxDist = target.length >= 11 ? 2 : 1;
    const dist = damerauLevenshtein(lower, target);
    if (dist > 0 && dist <= maxDist) {
      return target;
    }
  }
  return null;
}

/**
 * Emit PRL014 findings for probable typosquatting names in a list of entries.
 * @param {Array<any>} entries
 * @param {string} file
 * @returns {Array<any>}
 */
export function checkTyposquats(entries, file) {
  const findings = [];
  const seen = new Set();
  const rule = RULES.PRL014;
  for (const entry of entries) {
    if (entry.isLocal) continue;
    if (seen.has(entry.name)) continue;
    seen.add(entry.name);
    const target = detectTyposquat(entry.name, entry.ecosystem);
    if (target) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        message: `${entry.name}@${entry.version} looks suspiciously similar to popular package "${target}".`,
        hint: `Verify you intended to depend on "${entry.name}" and not "${target}" (possible typosquatting).`,
        ecosystem: entry.ecosystem,
        file,
        packageName: entry.name,
        fromVersion: null,
        toVersion: entry.version,
        location: entry.location ?? null,
        resolved: null,
      });
    }
  }
  return findings;
}

function resolveInstalledPackageDir(baseDir, entry) {
  if (entry.ecosystem === 'npm' && entry.location && entry.location.includes('node_modules/')) {
    const candidate = path.join(baseDir, entry.location);
    if (fs.existsSync(candidate)) return candidate;
  }
  const direct = path.join(baseDir, 'node_modules', entry.name);
  if (fs.existsSync(direct)) return direct;
  return null;
}

function collectJsFiles(pkgDir, scriptRefs) {
  const files = [];
  const seen = new Set();
  const addFile = (full) => {
    const norm = path.normalize(full);
    if (seen.has(norm) || !fs.existsSync(norm)) return;
    try {
      const st = fs.statSync(norm);
      if (st.isFile() && st.size <= MAX_FILE_BYTES) {
        seen.add(norm);
        files.push(norm);
      }
    } catch {
      // skip unreadable
    }
  };

  for (const ref of scriptRefs) {
    addFile(path.resolve(pkgDir, ref));
  }

  const walk = (dir, depth) => {
    if (files.length >= MAX_FILES_PER_PKG || depth > 3) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (files.length >= MAX_FILES_PER_PKG) return;
      if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'test' || ent.name === 'tests') {
        continue;
      }
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.isFile() && CODE_EXTENSIONS.has(path.extname(ent.name).toLowerCase())) {
        addFile(full);
      }
    }
  };
  walk(pkgDir, 0);
  return files;
}

function extractScriptReferencedFiles(scripts) {
  const refs = [];
  for (const cmd of Object.values(scripts)) {
    if (typeof cmd !== 'string') continue;
    const matches = cmd.matchAll(/\bnode\s+([^\s;|&"'<>]+\.(?:[cm]?js))\b/gi);
    for (const m of matches) {
      refs.push(m[1]);
    }
  }
  return refs;
}

function extractLicenseString(pkgJson) {
  if (typeof pkgJson.license === 'string' && pkgJson.license.trim()) {
    return pkgJson.license.trim();
  }
  if (pkgJson.license && typeof pkgJson.license.type === 'string' && pkgJson.license.type.trim()) {
    return pkgJson.license.type.trim();
  }
  if (Array.isArray(pkgJson.licenses) && pkgJson.licenses.length > 0) {
    const types = pkgJson.licenses.map((l) => (typeof l === 'string' ? l : l?.type)).filter(Boolean);
    if (types.length > 0) return types.join(' OR ');
  }
  return null;
}

function makeFinding(ruleId, entry, file, message, hint) {
  const rule = RULES[ruleId];
  return {
    ruleId: rule.id,
    severity: rule.severity,
    title: rule.title,
    message,
    hint,
    ecosystem: entry.ecosystem,
    file,
    packageName: entry.name,
    fromVersion: null,
    toVersion: entry.version,
    location: entry.location ?? null,
    resolved: null,
  };
}

/**
 * Inspect installed JS package code and lifecycle scripts statically (never executes code).
 * Also collects SPDX license metadata from installed `package.json` files.
 * @param {string} baseDir Directory containing `node_modules/`
 * @param {Array<any>} entries
 * @param {string} file Lockfile label for findings
 * @returns {{ findings: Array<any>, scannedPackages: number, skippedPackages: number, licenses: Map<string, string> }}
 */
export function scanInstalledPackages(baseDir, entries, file) {
  const findings = [];
  const licenses = new Map();
  let scannedPackages = 0;
  let skippedPackages = 0;
  const visitedDirs = new Set();

  for (const entry of entries) {
    if (entry.ecosystem !== 'npm' && entry.ecosystem !== 'pnpm') {
      skippedPackages++;
      continue;
    }
    const pkgDir = resolveInstalledPackageDir(baseDir, entry);
    if (!pkgDir) {
      skippedPackages++;
      continue;
    }
    if (visitedDirs.has(pkgDir)) continue;
    visitedDirs.add(pkgDir);

    const pkgJsonPath = path.join(pkgDir, 'package.json');
    if (!fs.existsSync(pkgJsonPath)) {
      skippedPackages++;
      continue;
    }

    let pkgJson;
    try {
      pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
    } catch {
      skippedPackages++;
      continue;
    }

    scannedPackages++;
    const lic = extractLicenseString(pkgJson);
    if (lic) {
      licenses.set(`${entry.name}@${entry.version}`, lic);
    }

    const scripts = pkgJson.scripts && typeof pkgJson.scripts === 'object' ? pkgJson.scripts : {};
    const lifecycleRefs = [];
    for (const key of LIFECYCLE_KEYS) {
      const cmd = scripts[key];
      if (typeof cmd !== 'string' || !cmd.trim()) continue;
      lifecycleRefs.push(...extractScriptReferencedFiles({ [key]: cmd }));
      for (const pat of SUSPICIOUS_SCRIPT_PATTERNS) {
        if (pat.re.test(cmd)) {
          findings.push(
            makeFinding(
              'PRL015',
              entry,
              file,
              `${entry.name}@${entry.version} has suspicious ${key} script (${pat.label}): ${cmd.slice(0, 120)}`,
              `Inspect ${entry.name}'s package.json "${key}" script before installing without --ignore-scripts.`
            )
          );
          break;
        }
      }
    }

    const scriptFileSet = new Set(lifecycleRefs.map((r) => path.normalize(path.resolve(pkgDir, r))));
    const jsFiles = collectJsFiles(pkgDir, lifecycleRefs);
    const emittedRules = new Set();

    for (const fullPath of jsFiles) {
      let content;
      try {
        content = fs.readFileSync(fullPath, 'utf8');
      } catch {
        continue;
      }
      const rel = path.relative(pkgDir, fullPath).replace(/\\/g, '/');

      if (!emittedRules.has('PRL016') && SENSITIVE_SOURCE_RE.test(content) && NETWORK_SINK_RE.test(content)) {
        emittedRules.add('PRL016');
        findings.push(
          makeFinding(
            'PRL016',
            entry,
            file,
            `${entry.name}@${entry.version} (${rel}) reads sensitive env/credential paths and performs outbound network calls in the same file.`,
            'Manually review this file immediately — combining credential/env reads with network sinks is a common exfiltration pattern.'
          )
        );
      }

      const hasDynamicDecode = DYNAMIC_EXEC_RE.test(content) && OBFUSCATION_DECODE_RE.test(content);
      const hasHexBlob = HEX_BLOB_RE.test(content);
      const isInstallScriptFile = scriptFileSet.has(path.normalize(fullPath));
      const longestLine = isInstallScriptFile
        ? content.split('\n').reduce((max, l) => Math.max(max, l.length), 0)
        : 0;
      const wsRatio = isInstallScriptFile && content.length > 0
        ? (content.match(/\s/g)?.length ?? 0) / content.length
        : 1;
      const isObfuscatedInstall = isInstallScriptFile && longestLine > 4000 && wsRatio < 0.02;

      if (!emittedRules.has('PRL017') && (hasDynamicDecode || hasHexBlob || isObfuscatedInstall)) {
        emittedRules.add('PRL017');
        const reason = hasDynamicDecode
          ? 'dynamic eval/Function paired with encoded decoding'
          : hasHexBlob
            ? 'long hex/unicode escape sequence blob'
            : 'heavily obfuscated single-line install script';
        findings.push(
          makeFinding(
            'PRL017',
            entry,
            file,
            `${entry.name}@${entry.version} (${rel}) exhibits ${reason}.`,
            'Deobfuscate and verify the runtime behavior before trusting this version.'
          )
        );
      }

      if (!emittedRules.has('PRL018')) {
        if (WEBHOOK_EXFIL_RE.test(content)) {
          emittedRules.add('PRL018');
          findings.push(
            makeFinding(
              'PRL018',
              entry,
              file,
              `${entry.name}@${entry.version} (${rel}) references a webhook or pastebin-style outbound endpoint.`,
              'Verify why this package contacts an external webhook/paste endpoint.'
            )
          );
        } else {
          RAW_IPV4_URL_RE.lastIndex = 0;
          let m;
          while ((m = RAW_IPV4_URL_RE.exec(content)) !== null) {
            const octets = m.slice(1, 5).map(Number);
            if (octets.every((n) => n >= 0 && n <= 255) && !isPrivateOrLocalIp(octets[0], octets[1])) {
              emittedRules.add('PRL018');
              findings.push(
                makeFinding(
                  'PRL018',
                  entry,
                  file,
                  `${entry.name}@${entry.version} (${rel}) contains a hardcoded public IP URL (${octets.join('.')}).`,
                  'Review why the package connects directly to a raw IP address instead of a domain.'
                )
              );
              break;
            }
          }
        }
      }
    }
  }

  return { findings, scannedPackages, skippedPackages, licenses };
}
