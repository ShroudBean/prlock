import fs from 'node:fs';
import path from 'node:path';
import { RULES, SEVERITY_ORDER } from './analyze.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__']);
const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sh|bash|zsh|dash)\b/i;
const SECRET_ENV_NAME_RE = /(?:^|[^A-Z0-9])(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)(?:$|[^A-Z0-9])/i;
const SHA1_PIN_RE = /@[0-9a-f]{40}(?:\s|$|#)/i;
const DIGEST_PIN_RE = /@sha256:[0-9a-f]{64}$/i;

function makeIacFinding(ruleId, file, line, message, hint) {
  const rule = RULES[ruleId];
  return {
    ruleId: rule.id,
    severity: rule.severity,
    title: rule.title,
    message,
    hint,
    ecosystem: 'iac',
    file,
    packageName: path.basename(file),
    fromVersion: null,
    toVersion: line ? `line ${line}` : null,
    location: line ? `line:${line}` : null,
    resolved: null,
    line: line ?? 1,
  };
}

function summarizeIac(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (bySeverity[f.severity] !== undefined) bySeverity[f.severity]++;
  }
  return {
    totalFindings: findings.length,
    bySeverity,
    added: 0,
    removed: 0,
    upgraded: 0,
    downgraded: 0,
    modified: 0,
    duplicateAdded: 0,
    unchanged: 1,
  };
}

function sortIacFindings(findings) {
  return [...findings].sort((a, b) => {
    const sev = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sev !== 0) return sev;
    if (a.ruleId !== b.ruleId) return a.ruleId.localeCompare(b.ruleId);
    return (a.line ?? 0) - (b.line ?? 0);
  });
}

function isDockerfileName(name) {
  return name === 'Dockerfile' || name.startsWith('Dockerfile.') || name.endsWith('.Dockerfile');
}

function isKubernetesManifest(content) {
  return /^\s*apiVersion\s*:/m.test(content) && /^\s*kind\s*:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob|ReplicaSet)\b/m.test(content);
}

function isComposeFile(name) {
  return /^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$/i.test(name);
}

function isCloudFormationTemplate(content) {
  return /^\s*AWSTemplateFormatVersion\s*:/m.test(content) || (/^\s*Resources\s*:/m.test(content) && /\bType\s*:\s*AWS::/m.test(content));
}

/**
 * Discover Dockerfiles, GitHub Actions workflows, Terraform `.tf`, Kubernetes YAML,
 * Helm charts, Docker Compose files, and AWS CloudFormation templates inside `cwd`.
 * @param {string} cwd
 * @param {{ recursive?: boolean }} [options]
 * @returns {Array<{ relPath: string, kind: 'dockerfile' | 'workflow' | 'terraform' | 'kubernetes' | 'helm' | 'compose' | 'cloudformation' }>}
 */
export function discoverIacFiles(cwd, options = {}) {
  const results = [];
  const wfDir = path.join(cwd, '.github', 'workflows');
  if (fs.existsSync(wfDir) && fs.statSync(wfDir).isDirectory()) {
    for (const ent of fs.readdirSync(wfDir, { withFileTypes: true })) {
      if (ent.isFile() && /\.ya?ml$/i.test(ent.name)) {
        results.push({
          relPath: path.posix.join('.github', 'workflows', ent.name),
          kind: 'workflow',
        });
      }
    }
  }

  const walk = (dir, depth, insideHelm) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const isHelmChartDir = insideHelm || entries.some((e) => e.isFile() && e.name === 'Chart.yaml');
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const relPath = path.relative(cwd, full).replace(/\\/g, '/');
      if (ent.isFile()) {
        if (isDockerfileName(ent.name)) {
          results.push({ relPath, kind: 'dockerfile' });
        } else if (ent.name.endsWith('.tf')) {
          results.push({ relPath, kind: 'terraform' });
        } else if (/\.ya?ml$/i.test(ent.name) && !relPath.startsWith('.github/workflows/')) {
          if (isComposeFile(ent.name)) {
            results.push({ relPath, kind: 'compose' });
          } else if (isHelmChartDir && (relPath.includes('/templates/') || /^templates\//.test(relPath) || /^values.*\.ya?ml$/i.test(ent.name))) {
            results.push({ relPath, kind: 'helm' });
          } else {
            try {
              const sample = fs.readFileSync(full, 'utf8').slice(0, 8192);
              if (isKubernetesManifest(sample)) {
                results.push({ relPath, kind: 'kubernetes' });
              } else if (isCloudFormationTemplate(sample)) {
                results.push({ relPath, kind: 'cloudformation' });
              }
            } catch {
              // skip unreadable
            }
          }
        }
      } else if (options.recursive && ent.isDirectory() && depth < 5 && !SKIP_DIRS.has(ent.name)) {
        walk(full, depth + 1, isHelmChartDir);
      }
    }
  };
  walk(cwd, 0, false);

  return results.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function joinDockerfileContinuations(content) {
  const rawLines = content.replace(/\r\n/g, '\n').split('\n');
  const logical = [];
  let buf = '';
  let startLine = 1;
  for (let i = 0; i < rawLines.length; i++) {
    const trimmed = rawLines[i].trimEnd();
    if (!buf) startLine = i + 1;
    if (trimmed.endsWith('\\')) {
      buf += `${trimmed.slice(0, -1)} `;
    } else {
      buf += trimmed;
      logical.push({ line: startLine, text: buf.trim() });
      buf = '';
    }
  }
  if (buf.trim()) logical.push({ line: startLine, text: buf.trim() });
  return logical;
}

/**
 * Scan Dockerfile text for common Trivy-style container security misconfigurations.
 * @param {string} content
 * @param {string} file
 */
export function scanDockerfile(content, file) {
  const instructions = joinDockerfileContinuations(content);
  const findings = [];
  let hasNonRootUser = false;
  let lastUser = null;
  let lastUserLine = null;
  let sawFrom = false;
  const stageNames = new Set();

  for (const { line, text } of instructions) {
    if (!text || text.startsWith('#')) continue;
    const match = text.match(/^([A-Z]+)\s+(.*)$/i);
    if (!match) continue;
    const op = match[1].toUpperCase();
    const rest = match[2].trim();

    if (op === 'FROM') {
      sawFrom = true;
      hasNonRootUser = false;
      lastUser = null;
      lastUserLine = null;
      const parts = rest.split(/\s+/).filter((p) => !p.startsWith('--'));
      const image = parts[0] ?? '';
      const asIdx = parts.findIndex((p) => p.toUpperCase() === 'AS');
      if (asIdx >= 0 && parts[asIdx + 1]) stageNames.add(parts[asIdx + 1].toLowerCase());

      if (image && image.toLowerCase() !== 'scratch' && !stageNames.has(image.toLowerCase()) && !image.includes('$')) {
        const hasDigest = DIGEST_PIN_RE.test(image);
        const tagPart = image.includes('@') ? image.split('@')[0] : image;
        const lastColon = tagPart.lastIndexOf(':');
        const lastSlash = tagPart.lastIndexOf('/');
        const hasTag = lastColon > lastSlash;
        const tag = hasTag ? tagPart.slice(lastColon + 1).toLowerCase() : '';
        if (!hasDigest && (!hasTag || tag === 'latest')) {
          findings.push(
            makeIacFinding(
              'PRL021',
              file,
              line,
              `${file}:${line} uses unpinned base image "${image}".`,
              'Pin base images to an explicit version tag and ideally a sha256 digest.'
            )
          );
        }
      }
    } else if (op === 'USER') {
      lastUser = rest.split(':')[0].trim().toLowerCase();
      lastUserLine = line;
      hasNonRootUser = lastUser !== '' && lastUser !== 'root' && lastUser !== '0';
    } else if (op === 'RUN') {
      if (PIPE_TO_SHELL_RE.test(rest)) {
        findings.push(
          makeIacFinding(
            'PRL022',
            file,
            line,
            `${file}:${line} pipes a remote download directly into a shell.`,
            'Download the artifact separately, verify its SHA-256 checksum, then execute it.'
          )
        );
      }
    } else if (op === 'ENV' || op === 'ARG') {
      const key = rest.split(/[\s=]/)[0] ?? '';
      // Skip pointer variables referencing secret file paths (e.g. `POSTGRES_PASSWORD_FILE`, `ANSIBLE_VAULT_PASSWORD_FILE`)
      if (SECRET_ENV_NAME_RE.test(key) && !/(?:_FILE|_PATH|_DIR)$/i.test(key)) {
        findings.push(
          makeIacFinding(
            'PRL023',
            file,
            line,
            `${file}:${line} declares secret-like ${op} "${key}".`,
            'Pass secrets via runtime environment variables or BuildKit --mount=type=secret instead of ENV/ARG.'
          )
        );
      }
    } else if (op === 'ADD') {
      if (/^https?:\/\//i.test(rest)) {
        findings.push(
          makeIacFinding(
            'PRL024',
            file,
            line,
            `${file}:${line} uses ADD with remote URL.`,
            'Use curl/wget with explicit checksum verification instead of ADD for remote downloads.'
          )
        );
      }
    }
  }

  if (sawFrom && (!hasNonRootUser || lastUser === 'root' || lastUser === '0')) {
    findings.push(
      makeIacFinding(
        'PRL020',
        file,
        lastUserLine ?? 1,
        lastUser === 'root' || lastUser === '0'
          ? `${file}:${lastUserLine} runs as root user.`
          : `${file} does not specify a non-root USER instruction.`,
        'Add a dedicated non-root USER before the final CMD/ENTRYPOINT.'
      )
    );
  }

  const sorted = sortIacFindings(findings);
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: 'iac',
    summary: summarizeIac(sorted),
    findings: sorted,
    changes: [],
  };
}

/**
 * Scan a GitHub Actions workflow YAML for supply-chain and CI hardening issues.
 * @param {string} content
 * @param {string} file
 */
export function scanWorkflow(content, file) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  const hasPullRequestTarget =
    /^\s*on\s*:\s*(?:pull_request_target\b|\[[^\]\n]*\bpull_request_target\b)/m.test(content) ||
    /^\s*pull_request_target\s*(?::|$)/m.test(content);

  let inRunBlock = false;
  let runIndent = -1;
  let inCheckout = false;
  let checkoutIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const lineNo = i + 1;
    const stripped = raw.replace(/\s+#.*$/, '');
    const trimmed = stripped.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = stripped.length - stripped.trimStart().length;

    if (inRunBlock) {
      if (indent > runIndent) {
        if (PIPE_TO_SHELL_RE.test(trimmed)) {
          findings.push(
            makeIacFinding(
              'PRL026',
              file,
              lineNo,
              `${file}:${lineNo} pipes a remote script directly into a shell in run step.`,
              'Download, verify checksum/signature, and then execute.'
            )
          );
        }
        continue;
      }
      inRunBlock = false;
    }

    if (inCheckout && indent <= checkoutIndent) {
      inCheckout = false;
    }

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(
          'PRL028',
          file,
          lineNo,
          `${file}:${lineNo} grants overly broad "permissions: write-all".`,
          'Restrict GITHUB_TOKEN permissions to explicit least-privilege scopes (e.g. contents: read).'
        )
      );
    }

    const usesMatch = trimmed.match(/^(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?/);
    if (usesMatch) {
      const ref = usesMatch[1];
      if (ref.includes('actions/checkout')) {
        inCheckout = true;
        checkoutIndent = indent;
      }
      if (!ref.startsWith('./') && !ref.startsWith('../')) {
        if (ref.startsWith('docker://')) {
          if (!DIGEST_PIN_RE.test(ref)) {
            findings.push(
              makeIacFinding(
                'PRL025',
                file,
                lineNo,
                `${file}:${lineNo} uses unpinned container action "${ref}".`,
                'Pin docker:// actions to a @sha256 digest to prevent mutable tag attacks.'
              )
            );
          }
        } else if (!SHA1_PIN_RE.test(ref)) {
          findings.push(
            makeIacFinding(
              'PRL025',
              file,
              lineNo,
              `${file}:${lineNo} uses mutable GitHub Action ref "${ref}".`,
              'Pin third-party actions to a full 40-character commit SHA (with the version tag as a trailing comment).'
            )
          );
        }
      }
    }

    if (inCheckout && hasPullRequestTarget && /^ref\s*:\s*.*github\.event\.pull_request\.head\.(?:sha|ref)/i.test(trimmed)) {
      findings.push(
        makeIacFinding(
          'PRL027',
          file,
          lineNo,
          `${file}:${lineNo} checks out PR head code inside a pull_request_target workflow.`,
          'Avoid checking out untrusted fork code under pull_request_target; use pull_request or isolate privileged steps.'
        )
      );
    }

    const runMatch = trimmed.match(/^(?:-\s*)?run\s*:\s*(.*)$/);
    if (runMatch) {
      const rhs = runMatch[1].trim();
      if (rhs === '|' || rhs === '|-' || rhs === '|+' || rhs === '>' || rhs === '>-') {
        inRunBlock = true;
        runIndent = indent;
      } else if (PIPE_TO_SHELL_RE.test(rhs)) {
        findings.push(
          makeIacFinding(
            'PRL026',
            file,
            lineNo,
            `${file}:${lineNo} pipes a remote script directly into a shell in run step.`,
            'Download, verify checksum/signature, and then execute.'
          )
        );
      }
    }
  }

  const sorted = sortIacFindings(findings);
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: 'iac',
    summary: summarizeIac(sorted),
    findings: sorted,
    changes: [],
  };
}

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 27017, 6379, 9200]);

/**
 * Scan Terraform `.tf` configuration for high-risk misconfigurations (`PRL036`).
 * @param {string} content
 * @param {string} file
 */
export function scanTerraform(content, file) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  const hasPublicCidr = /0\.0\.0\.0\/0|::\/0/.test(content);
  const hasWildcardAction = /["']\*["']/.test(content) && /"Action"\s*:|actions\s*=/i.test(content);
  const hasWildcardResource = /"Resource"\s*:\s*"\*"|resources\s*=\s*\[\s*["']\*["']\s*\]/i.test(content);

  let inIngress = false;
  let braceDepth = 0;
  let fromPort = null;
  let toPort = null;
  let ingressPublic = false;
  let ingressLine = 1;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i].replace(/#.*$/, '').replace(/\/\/.*$/, '');
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (/\bingress\s*\{/.test(trimmed)) {
      inIngress = true;
      braceDepth = 1;
      fromPort = null;
      toPort = null;
      ingressPublic = false;
      ingressLine = lineNo;
      continue;
    }
    if (inIngress) {
      for (const ch of trimmed) {
        if (ch === '{') braceDepth++;
        else if (ch === '}') braceDepth--;
      }
      const fp = trimmed.match(/from_port\s*=\s*(\d+)/);
      if (fp) fromPort = Number(fp[1]);
      const tp = trimmed.match(/to_port\s*=\s*(\d+)/);
      if (tp) toPort = Number(tp[1]);
      if (/0\.0\.0\.0\/0|::\/0/.test(trimmed)) ingressPublic = true;
      if (braceDepth <= 0) {
        inIngress = false;
        if (ingressPublic && fromPort !== null && toPort !== null) {
          const exposed = [...SENSITIVE_PORTS].filter((p) => p >= fromPort && p <= toPort);
          if (exposed.length > 0) {
            findings.push(
              makeIacFinding(
                'PRL036',
                file,
                ingressLine,
                `${file}:${ingressLine} exposes sensitive port(s) ${exposed.join(', ')} to the public internet (0.0.0.0/0).`,
                'Restrict cidr_blocks to trusted VPN/office ranges or remove public ingress.'
              )
            );
          }
        }
      }
    }

    if (/\b(?:encrypted|storage_encrypted|kms_key_id)\s*=\s*false\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(
          'PRL036',
          file,
          lineNo,
          `${file}:${lineNo} explicitly disables encryption (${trimmed}).`,
          'Enable encryption at rest for storage, databases, and EBS volumes.'
        )
      );
    }

    if (/\bacl\s*=\s*["']public-read(?:-write)?["']/i.test(trimmed)) {
      findings.push(
        makeIacFinding(
          'PRL036',
          file,
          lineNo,
          `${file}:${lineNo} sets a public S3 ACL (${trimmed}).`,
          'Use private ACLs and S3 Block Public Access unless static public hosting is strictly intended.'
        )
      );
    }

    const secretAssign = trimmed.match(/\b([a-zA-Z0-9_]*(?:password|secret|api_key|token|private_key)[a-zA-Z0-9_]*)\s*=\s*["']([^"'${}]{6,})["']/i);
    if (
      secretAssign &&
      !/(?:^http_tokens$|_tokens$|_token_(?:url|uri|ttl|endpoint|type|arn|name|id|ref)$|_secret_(?:arn|name|id|ref|path|file)$|_password_(?:file|path)$)/i.test(secretAssign[1]) &&
      !/^(?:required|optional)$/i.test(secretAssign[2].trim())
    ) {
      findings.push(
        makeIacFinding(
          'PRL036',
          file,
          lineNo,
          `${file}:${lineNo} hardcodes secret-like Terraform value for "${secretAssign[1]}".`,
          'Supply secrets via variables without defaults, AWS Secrets Manager, or Vault.'
        )
      );
    }
  }

  if (hasWildcardAction && hasWildcardResource) {
    findings.push(
      makeIacFinding(
        'PRL036',
        file,
        1,
        `${file} defines a wildcard IAM policy (Action "*" on Resource "*").`,
        'Apply least-privilege IAM actions and scoped resource ARNs.'
      )
    );
  }
  void hasPublicCidr;

  const sorted = sortIacFindings(findings);
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: 'iac',
    summary: summarizeIac(sorted),
    findings: sorted,
    changes: [],
  };
}

/**
 * Scan Kubernetes manifest YAML or Helm template/values YAML (`PRL037` or `PRL038`).
 * @param {string} content
 * @param {string} file
 * @param {'kubernetes' | 'helm'} [kind]
 */
export function scanKubernetesYaml(content, file, kind = 'kubernetes') {
  const ruleId = kind === 'helm' ? 'PRL038' : 'PRL037';
  const label = kind === 'helm' ? 'Helm' : 'Kubernetes';
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  let prevEnvName = null;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i].replace(/\s+#.*$/, '');
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} enables privileged container execution (${label}).`, 'Set securityContext.privileged: false and grant only required capabilities.')
      );
    }
    if (/^hostNetwork\s*:\s*true\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} enables hostNetwork: true (${label}).`, 'Avoid sharing the host network namespace.')
      );
    }
    if (/^hostPID\s*:\s*true\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} enables hostPID: true (${label}).`, 'Avoid sharing the host PID namespace.')
      );
    }
    if (/^allowPrivilegeEscalation\s*:\s*true\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} enables allowPrivilegeEscalation: true (${label}).`, 'Set allowPrivilegeEscalation: false.')
      );
    }
    if (/^runAsUser\s*:\s*0\b/i.test(trimmed)) {
      findings.push(
        makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} runs container as root (runAsUser: 0, ${label}).`, 'Set runAsNonRoot: true and a non-zero runAsUser.')
      );
    }

    const imgMatch = trimmed.match(/^(?:-\s*)?image\s*:\s*["']?([^"'\s#]+)["']?/);
    if (imgMatch && !imgMatch[1].includes('{{')) {
      const image = imgMatch[1];
      const hasDigest = DIGEST_PIN_RE.test(image);
      const lastColon = image.lastIndexOf(':');
      const lastSlash = image.lastIndexOf('/');
      const hasTag = lastColon > lastSlash;
      const tag = hasTag ? image.slice(lastColon + 1).toLowerCase() : '';
      if (!hasDigest && (!hasTag || tag === 'latest')) {
        findings.push(
          makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} uses unpinned container image "${image}" (${label}).`, 'Pin container images to a version tag and ideally a @sha256 digest.')
        );
      }
    }

    const nameMatch = trimmed.match(/^(?:-\s*)?name\s*:\s*["']?([A-Z0-9_]+)["']?$/i);
    if (nameMatch) {
      prevEnvName = nameMatch[1];
    } else if (prevEnvName && /^value\s*:\s*["']?([^"'{}\s#]{4,})["']?/.test(trimmed)) {
      if (SECRET_ENV_NAME_RE.test(prevEnvName)) {
        findings.push(
          makeIacFinding(ruleId, file, lineNo, `${file}:${lineNo} hardcodes secret env "${prevEnvName}" in plain YAML (${label}).`, 'Reference a Kubernetes Secret via valueFrom.secretKeyRef instead of plaintext value.')
        );
      }
      prevEnvName = null;
    } else if (/^valueFrom\s*:/.test(trimmed)) {
      prevEnvName = null;
    }
  }

  const sorted = sortIacFindings(findings);
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: 'iac',
    summary: summarizeIac(sorted),
    findings: sorted,
    changes: [],
  };
}

/**
 * Scan Docker Compose or AWS CloudFormation YAML (`PRL040`).
 * @param {string} content
 * @param {string} file
 * @param {'compose' | 'cloudformation'} kind
 */
export function scanComposeOrCloudFormation(content, file, kind) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const trimmed = lines[i].replace(/\s+#.*$/, '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (kind === 'compose') {
      if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} enables privileged: true in Docker Compose.`, 'Remove privileged: true and grant minimal capabilities.'));
      }
      if (/^network_mode\s*:\s*["']?host["']?\b/i.test(trimmed) || /^pid\s*:\s*["']?host["']?\b/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} shares host namespace (${trimmed}) in Docker Compose.`, 'Use isolated bridge networks and PID namespaces.'));
      }
      if (/docker\.sock/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} mounts the Docker socket into a container.`, 'Mounting docker.sock grants root-equivalent host access; avoid or use a restricted socket proxy.'));
      }
      if (/^\-\s*["']?(?:0\.0\.0\.0:)?(?:22|3389|5432|3306|6379|27017):/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} exposes sensitive port on all interfaces (${trimmed}).`, 'Bind to 127.0.0.1:<port> for local development.'));
      }
    } else {
      if (/CidrIp\s*:\s*["']?0\.0\.0\.0\/0["']?/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} opens CloudFormation ingress to 0.0.0.0/0.`, 'Restrict CidrIp to trusted networks.'));
      }
      if (/AccessControl\s*:\s*["']?PublicRead(?:Write)?["']?/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} sets public S3 AccessControl in CloudFormation.`, 'Use Private ACL with PublicAccessBlockConfiguration.'));
      }
      if (/StorageEncrypted\s*:\s*false\b/i.test(trimmed) || /Encrypted\s*:\s*false\b/i.test(trimmed)) {
        findings.push(makeIacFinding('PRL040', file, lineNo, `${file}:${lineNo} disables encryption at rest in CloudFormation.`, 'Enable encryption for storage and databases.'));
      }
    }
  }
  const sorted = sortIacFindings(findings);
  return {
    schemaVersion: 1,
    mode: 'audit',
    file,
    ecosystem: 'iac',
    summary: summarizeIac(sorted),
    findings: sorted,
    changes: [],
  };
}

/**
 * Scan all discovered Dockerfiles, GitHub Actions workflows, Terraform `.tf`,
 * Kubernetes manifests, Helm templates/values, Docker Compose, and CloudFormation in `cwd`.
 * @param {string} cwd
 * @param {{ recursive?: boolean, ignoreRules?: string[] }} [options]
 * @returns {Array<any>}
 */
export function scanIacWorkspace(cwd, options = {}) {
  const ignoreRules = new Set((options.ignoreRules ?? []).map((r) => r.trim().toUpperCase()));
  const files = discoverIacFiles(cwd, { recursive: options.recursive });
  const reports = [];
  for (const item of files) {
    const full = path.join(cwd, item.relPath);
    const content = fs.readFileSync(full, 'utf8');
    let report;
    if (item.kind === 'dockerfile') report = scanDockerfile(content, item.relPath);
    else if (item.kind === 'workflow') report = scanWorkflow(content, item.relPath);
    else if (item.kind === 'terraform') report = scanTerraform(content, item.relPath);
    else if (item.kind === 'compose' || item.kind === 'cloudformation') report = scanComposeOrCloudFormation(content, item.relPath, item.kind);
    else report = scanKubernetesYaml(content, item.relPath, item.kind);
    if (ignoreRules.size > 0) {
      report.findings = report.findings.filter((f) => !ignoreRules.has(f.ruleId.toUpperCase()));
      report.summary = summarizeIac(report.findings);
    }
    reports.push(report);
  }
  return reports;
}
