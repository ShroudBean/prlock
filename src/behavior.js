import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULES } from './analyze.js';
import { analyzeJsIndirection } from './ast.js';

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

const KNOWN_LEGIT_PACKAGES = Object.freeze({
  npm: new Set([
    'preact', 'color', 'dargs', 'crypt', 'lodash-es', 'chalk-pipe', 'clsx', 'minimatch',
    'glob-parent', 'esbuild-wasm', 'postcss-selector-parser', 'yargs-parser', 'ts-node',
    'sass-loader', 'cookie-parser', 'node-sass', 'vue-router', 'next-auth', 'react-is',
    'jest-diff', 'mocha-junit-reporter', 'chokidar', 'debug-fabulous', 'jiti',
    'react-rnd', 'semiver', 'mquery', 'vargs', 'minimost', 'tslint',
  ]),
  cargo: new Set([
    'hypher', 'base62', 'base64ct', 'bytes-utils', 'serde_yaml', 'serde_bytes', 'clap_lex',
    'clap_derive', 'clap_builder', 'hyper-util', 'tokio-util', 'tracing-core', 'tracing-subscriber',
    'rustls-webpki', 'http-body', 'http-body-util', 'sha1', 'sha3', 'tower-http', 'tower-service',
    'manyhow', 'cbindgen', 'iter_tools',
  ]),
  uv: new Set([
    'pyaml', 'ruamel-yaml', 'pyyaml-env-tag', 'httpx-sse', 'httpcore', 'types-pyyaml',
    'pytest-cov', 'pytest-asyncio', 'requests-oauthlib', 'flask-cors', 'django-cors-headers',
    'fastapi-cli', 'pydantic-core', 'sqlalchemy-utils', 'botocore', 's3transfer', 'uvloop',
  ]),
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
  if (ecosystem === 'pnpm' || ecosystem === 'yarn') return 'npm';
  if (ecosystem === 'poetry') return 'uv';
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
  if (KNOWN_LEGIT_PACKAGES[group]?.has(lower)) return null;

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

const CONCEALED_API_CHECKS = [
  { re: /\b(?:global|globalThis|window)\.eval\b|\beval\s*\(/, label: 'eval' },
  { re: /\bnew\s+Function\s*\(|\b(?:global|globalThis|window)\.Function\b/, label: 'Function constructor' },
  { re: /\bchild_process\b/, label: 'child_process' },
  { re: /process\.env\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|AUTH|CREDENTIAL)\b/i, label: 'secret env access' },
  { re: /(?:\.ssh|\.aws|\.npmrc|\.pypirc|id_rsa|keychain)/i, label: 'credential path' },
  { re: /\bhttps?:\/\/(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot|pastebin\.com\/raw|webhook\.site|oastify\.com)/i, label: 'webhook/paste URL' },
  { re: /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sh|bash|zsh|dash)\b/i, label: 'curl/wget piped to shell' },
];

/**
 * Lightweight static JS literal deobfuscator (never executes code).
 * Folds hex/unicode escapes, string concatenation, bracket property lookups,
 * numeric String.fromCharCode calls, and printable Buffer.from(..., 'base64') literals.
 * @param {string} src
 * @returns {{ normalized: string, revealed: string[] }}
 */
export function deobfuscateJsSnippet(src) {
  if (!src || typeof src !== 'string') return { normalized: '', revealed: [] };
  let out = src;

  // 1. Decode \xNN and printable ASCII \u00NN escapes
  out = out.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => {
    const code = Number.parseInt(h, 16);
    return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : `\\x${h}`;
  });
  out = out.replace(/\\u00([2-7][0-9a-fA-F])/g, (_, h) => {
    return String.fromCharCode(Number.parseInt(h, 16));
  });

  // 2. Decode pure-numeric String.fromCharCode(101, 118, 97, 108)
  out = out.replace(/String\.fromCharCode\s*\(([0-9,\s]+)\)/g, (full, args) => {
    const parts = args.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0 || parts.length > 256) return full;
    const codes = parts.map((p) => Number.parseInt(p, 10));
    if (codes.some((c) => !Number.isFinite(c) || c < 0x20 || c > 0x7e)) return full;
    return JSON.stringify(String.fromCharCode(...codes));
  });

  // 3. Fold adjacent string literal concatenations (up to 4 passes for chained concats)
  for (let pass = 0; pass < 4; pass++) {
    const next = out.replace(
      /(['"])([^"'\\\r\n]{0,120})\1\s*\+\s*(['"])([^"'\\\r\n]{0,120})\3/g,
      (_, q, a, _q2, b) => `${q}${a}${b}${q}`
    );
    if (next === out) break;
    out = next;
  }

  // 4. Fold simple ['a','b','c'].join('') string arrays
  out = out.replace(/\[((?:\s*['"][^"'\\\r\n]{0,32}['"]\s*,?){2,32})\]\.join\(\s*(['"])\2\s*\)/g, (full, inner) => {
    const items = [];
    for (const m of inner.matchAll(/['"]([^"'\\\r\n]{0,32})['"]/g)) items.push(m[1]);
    return items.length >= 2 ? JSON.stringify(items.join('')) : full;
  });

  // 5. Normalize bracket property lookups on known globals/objects (including process.env['KEY'])
  out = out.replace(
    /\b(global|globalThis|window|process|self)\s*\[\s*(['"])([a-zA-Z_$][a-zA-Z0-9_$]*)\2\s*\]/g,
    (_, obj, _q, prop) => `${obj}.${prop}`
  );
  out = out.replace(
    /\b(process\.env)\s*\[\s*(['"])([a-zA-Z_$][a-zA-Z0-9_$]*)\2\s*\]/g,
    (_, obj, _q, prop) => `${obj}.${prop}`
  );

  // 6. Decode standalone printable base64 Buffer.from / atob literals
  const decodedBlobs = [];
  out.replace(
    /(?:Buffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=]{12,512})\1\s*,\s*['"]base64['"]\s*\)|atob\s*\(\s*(['"])([A-Za-z0-9+/=]{12,512})\3\s*\))/g,
    (_, _q1, b1, _q2, b2) => {
      const b64 = b1 ?? b2;
      try {
        const txt = Buffer.from(b64, 'base64').toString('utf8');
        if (txt.length >= 4 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(txt)) {
          decodedBlobs.push(txt);
        }
      } catch {
        // ignore invalid base64
      }
      return '';
    }
  );
  if (decodedBlobs.length > 0) {
    out += `\n${decodedBlobs.join('\n')}`;
  }

  const revealed = [];
  for (const check of CONCEALED_API_CHECKS) {
    if (!check.re.test(src) && check.re.test(out)) {
      revealed.push(check.label);
    }
  }
  return { normalized: out, revealed };
}

const PY_CMD_HOOK_RE = /\bcmdclass\s*=|\bclass\s+\w+\s*\(\s*(?:install|develop|egg_info)\s*\)/;
const PY_EXEC_DECODE_RE = /\b(?:eval|exec)\s*\([^)]*(?:b64decode|decompress|codecs\.decode|fromhex)\b/i;
const PY_DOWNLOAD_EXEC_RE = /\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output))\s*\([^)]*(?:curl|wget|powershell|certutil|base64\s+-d|b64decode|fromhex|codecs\.decode)/i;
const PY_CRED_RE = /(?:\.ssh|\.aws|\.pypirc|\.npmrc|id_rsa|credentials\.json|keychain|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|GITHUB_TOKEN|NPM_TOKEN)/i;
const PY_NET_RE = /\b(?:urllib\.request|requests\.(?:post|put|get)|httpx\.(?:post|put|get)|http\.client|socket\.(?:socket|create_connection))\b|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/i;

/**
 * Statically inspect a Python file (setup.py or package source) for suspicious behavior.
 * @param {string} content
 * @param {string} relPath
 * @param {boolean} isSetupPy
 * @returns {string | null} Short reason string if suspicious, else null.
 */
export function scanPythonSource(content, relPath, isSetupPy = false) {
  if (PY_EXEC_DECODE_RE.test(content)) {
    return `${relPath} executes dynamically decoded/decompressed payload`;
  }
  if (PY_DOWNLOAD_EXEC_RE.test(content)) {
    return `${relPath} runs shell downloader or encoded command via os/subprocess`;
  }
  if (PY_CRED_RE.test(content) && PY_NET_RE.test(content)) {
    return `${relPath} reads credential paths/tokens and performs outbound network calls in the same file`;
  }
  if (isSetupPy && PY_CMD_HOOK_RE.test(content) && (PY_NET_RE.test(content) || /\b(?:os\.system|subprocess\.)\b/.test(content))) {
    return `${relPath} defines an install-time cmdclass hook invoking network or shell commands`;
  }
  return null;
}

const RS_SHELL_CMD_RE = /Command::new\s*\(\s*["'](?:sh|bash|zsh|curl|wget|powershell|powershell\.exe|cmd|cmd\.exe)["']\s*\)/i;
const RS_CRED_RE = /(?:\.ssh|\.aws|\.cargo\/credentials|\.npmrc|id_rsa|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|OPENAI_API_KEY|CARGO_REGISTRY_TOKEN)/i;
const RS_NET_RE = /\b(?:reqwest|ureq|surf|hyper::Client|TcpStream::connect)\b|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|Command::new\s*\(\s*["'](?:curl|wget)["']\s*\)/i;
const RS_PROC_MACRO_RE = /#\[proc_macro(?:_derive|_attribute)?\b/;

/**
 * Statically inspect a Rust `build.rs` or proc-macro `src/lib.rs`.
 * @param {string} content
 * @param {string} relPath
 * @param {boolean} isBuildRs
 * @returns {string | null} Short reason string if suspicious, else null.
 */
export function scanCargoSource(content, relPath, isBuildRs = false) {
  if (!isBuildRs && !RS_PROC_MACRO_RE.test(content)) return null;
  if (RS_CRED_RE.test(content) && RS_NET_RE.test(content)) {
    return `${relPath} accesses credential paths/tokens and performs outbound network calls`;
  }
  if (RS_SHELL_CMD_RE.test(content) && /\b(?:https?:\/\/|curl|wget|powershell|base64)\b/i.test(content)) {
    return `${relPath} spawns shell/downloader command with remote or encoded execution`;
  }
  return null;
}

function findPythonSitePackages(baseDir) {
  const candidates = [];
  for (const venvName of ['.venv', 'venv', '.env']) {
    const winSp = path.join(baseDir, venvName, 'Lib', 'site-packages');
    if (fs.existsSync(winSp)) candidates.push(winSp);
    const posixLib = path.join(baseDir, venvName, 'lib');
    if (fs.existsSync(posixLib)) {
      try {
        for (const ent of fs.readdirSync(posixLib, { withFileTypes: true })) {
          if (ent.isDirectory() && ent.name.startsWith('python')) {
            const sp = path.join(posixLib, ent.name, 'site-packages');
            if (fs.existsSync(sp)) candidates.push(sp);
          }
        }
      } catch {
        // ignore
      }
    }
  }
  return candidates;
}

function findCargoRegistrySrcDirs() {
  const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
  const regSrc = path.join(cargoHome, 'registry', 'src');
  if (!fs.existsSync(regSrc)) return [];
  try {
    return fs.readdirSync(regSrc, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => path.join(regSrc, e.name));
  } catch {
    return [];
  }
}

function readPythonDistLicense(sitePkgDir, pkgName, pkgVer) {
  const norm = pkgName.toLowerCase().replace(/[-_.]+/g, '_');
  const exact = path.join(sitePkgDir, `${norm}-${pkgVer}.dist-info`, 'METADATA');
  if (!fs.existsSync(exact)) return null;
  try {
    const text = fs.readFileSync(exact, 'utf8');
    const expr = text.match(/^License-Expression:\s*(.+)$/im);
    if (expr && expr[1].trim()) return expr[1].trim();
    const lic = text.match(/^License:\s*(.+)$/im);
    if (lic && lic[1].trim() && lic[1].trim().length <= 60 && !/\bUNKNOWN\b/i.test(lic[1])) {
      return lic[1].trim();
    }
  } catch {
    // ignore
  }
  return null;
}

function readCargoLicense(crateDir) {
  const toml = path.join(crateDir, 'Cargo.toml');
  if (!fs.existsSync(toml)) return null;
  try {
    const text = fs.readFileSync(toml, 'utf8');
    const m = text.match(/^\s*license\s*=\s*["']([^"']+)["']/m);
    if (m) return m[1].trim();
  } catch {
    // ignore
  }
  return null;
}

function collectFilesByExt(dir, exts, maxFiles = 20) {
  const out = [];
  const walk = (cur, depth) => {
    if (out.length >= maxFiles || depth > 3) return;
    let items;
    try {
      items = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (out.length >= maxFiles) return;
      if (ent.name === '__pycache__' || ent.name === 'tests' || ent.name === 'test' || ent.name === '.git') continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(full, depth + 1);
      else if (ent.isFile() && exts.has(path.extname(ent.name).toLowerCase())) {
        try {
          if (fs.statSync(full).size <= MAX_FILE_BYTES) out.push(full);
        } catch {
          // skip
        }
      }
    }
  };
  walk(dir, 0);
  return out;
}

/**
 * Inspect installed JS (`node_modules/`), Python (`.venv`/`venv` site-packages),
 * and Cargo (`$CARGO_HOME/registry/src`) packages statically (never executes code).
 * Also collects SPDX license metadata from installed manifests/METADATA.
 * @param {string} baseDir Directory containing lockfile / venv / node_modules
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

  let pySiteDirs = null;
  let checkedRootSetupPy = false;
  let cargoRegDirs = null;

  for (const entry of entries) {
    if (entry.ecosystem === 'uv' || entry.ecosystem === 'poetry') {
      if (!checkedRootSetupPy) {
        checkedRootSetupPy = true;
        const rootSetup = path.join(baseDir, 'setup.py');
        if (fs.existsSync(rootSetup)) {
          try {
            if (fs.statSync(rootSetup).size <= MAX_FILE_BYTES) {
              const content = fs.readFileSync(rootSetup, 'utf8');
              const reason = scanPythonSource(content, 'setup.py', true);
              if (reason) {
                findings.push(
                  makeFinding(
                    'PRL031',
                    { ecosystem: entry.ecosystem, name: 'setup.py', version: 'local', location: 'setup.py' },
                    file,
                    `setup.py: ${reason}.`,
                    'Review this Python file before installing or running it in a privileged environment.'
                  )
                );
              }
            }
          } catch {
            // skip unreadable
          }
        }
      }
      if (pySiteDirs === null) pySiteDirs = findPythonSitePackages(baseDir);
      let pkgRoot = null;
      let spUsed = null;
      const norm = entry.name.toLowerCase().replace(/[-_.]+/g, '_');
      for (const sp of pySiteDirs) {
        for (const cand of [path.join(sp, norm), path.join(sp, entry.name)]) {
          if (fs.existsSync(cand) && fs.statSync(cand).isDirectory()) {
            pkgRoot = cand;
            spUsed = sp;
            break;
          }
        }
        if (pkgRoot) break;
      }
      if (!pkgRoot) {
        skippedPackages++;
        continue;
      }
      scannedPackages++;
      const lic = readPythonDistLicense(spUsed, entry.name, entry.version);
      if (lic) licenses.set(`${entry.name}@${entry.version}`, lic);

      const pyFiles = collectFilesByExt(pkgRoot, new Set(['.py']), 20);
      const localSetup = entry.isLocal ? path.join(baseDir, 'setup.py') : null;
      if (localSetup && fs.existsSync(localSetup)) pyFiles.unshift(localSetup);
      for (const full of pyFiles) {
        let content;
        try { content = fs.readFileSync(full, 'utf8'); } catch { continue; }
        const rel = path.relative(pkgRoot, full).replace(/\\/g, '/');
        const reason = scanPythonSource(content, rel, path.basename(full) === 'setup.py');
        if (reason) {
          findings.push(
            makeFinding(
              'PRL031',
              entry,
              file,
              `${entry.name}@${entry.version}: ${reason}.`,
              'Review this Python file before installing or running it in a privileged environment.'
            )
          );
          break;
        }
      }
      continue;
    }

    if (entry.ecosystem === 'cargo') {
      if (cargoRegDirs === null) cargoRegDirs = findCargoRegistrySrcDirs();
      let crateDir = null;
      for (const reg of cargoRegDirs) {
        const cand = path.join(reg, `${entry.name}-${entry.version}`);
        if (fs.existsSync(cand) && fs.statSync(cand).isDirectory()) {
          crateDir = cand;
          break;
        }
      }
      if (!crateDir) {
        skippedPackages++;
        continue;
      }
      scannedPackages++;
      const lic = readCargoLicense(crateDir);
      if (lic) licenses.set(`${entry.name}@${entry.version}`, lic);

      const targets = [
        { p: path.join(crateDir, 'build.rs'), isBuildRs: true },
        { p: path.join(crateDir, 'src', 'lib.rs'), isBuildRs: false },
      ];
      for (const t of targets) {
        if (!fs.existsSync(t.p)) continue;
        let content;
        try {
          if (fs.statSync(t.p).size > MAX_FILE_BYTES) continue;
          content = fs.readFileSync(t.p, 'utf8');
        } catch {
          continue;
        }
        const rel = path.relative(crateDir, t.p).replace(/\\/g, '/');
        const reason = scanCargoSource(content, rel, t.isBuildRs);
        if (reason) {
          findings.push(
            makeFinding(
              'PRL032',
              entry,
              file,
              `${entry.name}@${entry.version}: ${reason}.`,
              'Inspect this crate build script or proc-macro before running cargo build.'
            )
          );
          break;
        }
      }
      continue;
    }

    if (entry.ecosystem !== 'npm' && entry.ecosystem !== 'pnpm' && entry.ecosystem !== 'yarn') {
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
      const { normalized, revealed } = deobfuscateJsSnippet(content);
      const scanText = normalized || content;

      if (!emittedRules.has('PRL030') && revealed.length > 0) {
        emittedRules.add('PRL030');
        findings.push(
          makeFinding(
            'PRL030',
            entry,
            file,
            `${entry.name}@${entry.version} (${rel}) obfuscates sensitive behavior (${revealed.join(', ')}).`,
            'Manually review the encoded or split strings before running or installing this package.'
          )
        );
      }

      if (!emittedRules.has('PRL033') && content.length <= 128 * 1024) {
        const indirection = analyzeJsIndirection(scanText);
        if (indirection.length > 0) {
          emittedRules.add('PRL033');
          findings.push(
            makeFinding(
              'PRL033',
              entry,
              file,
              `${entry.name}@${entry.version} (${rel}) uses AST-level indirection: ${indirection.slice(0, 2).join('; ')}.`,
              'Review why this file aliases dangerous globals, uses computed global calls, or dynamically imports non-literal targets.'
            )
          );
        }
      }

      if (!emittedRules.has('PRL016') && SENSITIVE_SOURCE_RE.test(scanText) && NETWORK_SINK_RE.test(scanText)) {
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

      const hasDynamicDecode = DYNAMIC_EXEC_RE.test(scanText) && OBFUSCATION_DECODE_RE.test(content);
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
