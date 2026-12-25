# prlock

[![CI](https://github.com/ShroudBean/prlock/actions/workflows/ci.yml/badge.svg)](https://github.com/ShroudBean/prlock/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/prlock.svg)](https://www.npmjs.com/package/prlock)
[![dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Zero-dependency, offline-first supply-chain security CLI for **npm**, **pnpm**, **Yarn**, **Cargo**, **uv**, **Poetry**, and **Go**.

Unifies the core workflows of five separate tools inside one auditable, zero-runtime-dependency package:

- **Lockfile diff & risk audit** (`PRL001`–`PRL011`) — same-version integrity tampering, new install scripts, registry host switches, weakened/removed hashes, downgrades, major jumps, unpinned git refs, and redacted URL credentials across `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 & Berry), `Cargo.lock`, `uv.lock`, `poetry.lock`, and `go.sum`.
- **`lockfile-lint`-style provenance policy** — `--allow-host`, `--allowed-schemes`, `--strict-registry`, `--block-git`, `--block-local`.
- **GitHub `dependency-review-action`-style PR gating** — `--only-new` diff scoping, SPDX `--deny-license` / `--allow-license`, and `--deny-pkg` (supports globs like `@evil/*`).
- **OSV-Scanner-style CVE & `MAL-` malware scanning** — offline `--osv-db <file|dir>` or opt-in live `--osv` against `api.osv.dev`, plus **CISA KEV** and **FIRST EPSS** enrichment (`--kev-file` / `--epss-file` offline, or `--enrich` / `--online` live).
- **Socket-style behavior, JS deobfuscation & typosquat detection** — built-in popular-package typosquatting (`--typosquat`) and static `--scan-code` inspection (never executes code) for **JS `node_modules`** (including escape/concat/bracket/base64 deobfuscation via `PRL030`), **Python `.venv` / `setup.py`** (`PRL031`), and **Cargo `build.rs` / proc-macros** (`PRL032`).
- **Trivy-style IaC checks, CycloneDX 1.5 SBOM & standalone HTML dashboard** — Dockerfile & GitHub Actions hardening (`--scan-iac`), `--format cyclonedx` / `--sbom <file>`, and offline interactive `--format html`.

> **Offline by default:** `prlock` makes **zero network requests** unless you explicitly pass `--osv`, `--enrich`, or `--online`.

---

## Quick start

```bash
# Auto-detect dirty lockfile changes in working tree (or diff against main)
npx prlock

# Explicit git range (CI / PR review)
npx prlock --base origin/main --head HEAD

# Full offline suite: lockfile + typosquat + node_modules code scan + Dockerfile/Actions IaC
npx prlock --all

# Add live OSV CVE/MAL- lookup + CISA KEV + FIRST EPSS + CycloneDX SBOM
npx prlock --all --online --sbom sbom.cdx.json

# Fully air-gapped OSV + KEV + EPSS scan
npx prlock --audit --osv-db ./osv-db --kev-file ./kev.json --epss-file ./epss.csv

# Policy gating on newly added/changed PR packages only
npx prlock --base origin/main --head HEAD --only-new --deny-license GPL-3.0-only,AGPL-3.0-only --deny-pkg "@evil/*"

# Standalone Dockerfile & GitHub Actions scan (works outside git)
npx prlock --scan-iac --recursive
```

> **Node requirement:** Node.js `>= 18.0.0`

---

## Rules (`PRL001`–`PRL029`)

### Lockfile diff & provenance
| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL001` | `critical` | Same-version integrity change | Package kept the same version while its integrity hash changed (per-artifact aware for `uv.lock`). |
| `PRL002` | `high` | New install script | Package enables `hasInstallScript` (npm) or `requiresBuild` (pnpm). |
| `PRL003` | `high` | Registry or source host changed | Download host or source type switched compared to base lockfile. |
| `PRL004` | `high` | Insecure or non-registry source | Plaintext `http://`, direct tarball outside allowed hosts, or blocked host/scheme/git/local source. |
| `PRL005` | `high` | Integrity hash removed or weakened | Cryptographic hash dropped or downgraded (e.g. `sha512` → `sha1`). |
| `PRL006` | `medium` | Package downgraded | Package moved to an older version (semver and PEP 440 aware). |
| `PRL007` | `medium` | Major version jump | Package jumped across major versions. |
| `PRL008` | `medium` | Missing integrity hash | Non-local, non-git entry lacks a checksum. |
| `PRL009` | `low` | Duplicate version introduced | Extra version of an already-present package. |
| `PRL010` | `medium` | Unpinned git dependency | Git dependency uses a mutable branch/tag instead of a full commit SHA. |
| `PRL011` | `high` | Embedded credential in resolved URL | Userinfo or token-like query parameter in resolved URL (always redacted). |

### OSV-Scanner / KEV / EPSS
| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL012` | `critical` | Known malicious package | Matches a `MAL-` malware advisory in OSV (live or offline DB). |
| `PRL013` | `high`* | Known vulnerability (OSV/CVE) | Matches a known OSV advisory; severity follows advisory and auto-elevates to `critical` if listed in CISA KEV. |

### Socket-style typosquat & code behavior (`node_modules`, static only)
| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL014` | `medium` | Potential typosquatting | Unscoped name closely resembles a popular npm, Cargo, or PyPI package. |
| `PRL015` | `high` | Suspicious install script | Lifecycle script uses `curl \| sh`, encoded PowerShell, inline `node -e` network/exec, or credential paths. |
| `PRL016` | `critical` | Potential secret exfiltration | Same JS file reads env/credential paths and performs outbound network calls. |
| `PRL017` | `high` | Dynamic execution or obfuscation | `eval`/`Function` paired with decoding, long hex/unicode escape blobs, or obfuscated install scripts. |
| `PRL018` | `medium` | Raw IP or webhook endpoint | Hardcoded public IPv4 URL or webhook/pastebin-style exfil host. |
| `PRL030` | `high` | Obfuscated sensitive API or URL | Static JS deobfuscation revealed hidden `eval`, `Function`, `child_process`, secret env access, credential paths, webhooks, or `curl \| sh`. |
| `PRL031` | `high` | Suspicious Python package behavior | `setup.py` `cmdclass` hooks, encoded `exec`/`eval`, downloader subprocesses, or credential + network exfil in Python source. |
| `PRL032` | `high` | Suspicious Rust build script or proc-macro | Cargo `build.rs` or proc-macro crate spawns shell/downloader commands or combines credential/env access with outbound network calls. |
| `PRL033` | `high` | JS AST risky indirection | Lexical JS analysis caught aliased dangerous globals (`const e = eval`), computed global calls (`globalThis[k]()`), or dynamic non-literal `import()`. |
| `PRL034` | `medium` | Low-reputation or newly published package | Package is `< 14 days` old, deprecated/yanked, or missing repository metadata (`--reputation` / `--reputation-file`). |
| `PRL035` | `high` | Maintainer change or publish spike | Maintainer turnover or `>= 10` releases in the past 7 days. |
| `PRL036` | `high` | Terraform security misconfiguration | Public `0.0.0.0/0` SSH/RDP/DB ingress, disabled encryption, public S3 ACL, wildcard IAM `*`, or hardcoded secrets in `.tf`. |
| `PRL037` | `high` | Kubernetes security misconfiguration | `privileged`, `hostNetwork`, `hostPID`, `allowPrivilegeEscalation`, `runAsUser: 0`, unpinned image, or plaintext secret env in K8s YAML. |
| `PRL038` | `high` | Helm chart security misconfiguration | Same checks across `Chart.yaml` + `templates/` and `values*.yaml`. |
| `PRL039` | `critical` | Sandbox execution anomaly | Hardened Docker/Podman dry-run or `--sandbox-trace` probe detected restricted runtime activity. |
| `PRL040` | `high` | Docker Compose or CloudFormation misconfiguration | Privileged/host namespaces, `docker.sock` mount, exposed DB/SSH ports, public S3 ACL, `0.0.0.0/0` ingress, or disabled encryption. |
| `PRL041` | `critical` | Hardcoded secret or private key | Leaked AWS, GitHub, OpenAI, Anthropic, Slack, Stripe, Google API key, or PEM private key block (always masked). |

### Policy gating (`dependency-review`)
| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL019` | `high` | Disallowed package license | SPDX expression violates `--deny-license` or `--allow-license` (dual-license `OR` aware). |
| `PRL029` | `critical` | Denied package policy violation | Package matches `--deny-pkg` (exact name or prefix glob like `@evil/*`). |

### Trivy-style IaC & CI hardening (`Dockerfile`, `.github/workflows/*.yml`)
| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL020` | `medium` | Container runs as root | Final Dockerfile stage has no non-root `USER`. |
| `PRL021` | `medium` | Unpinned container base image | `FROM` uses `:latest` or omits tag and digest. |
| `PRL022` | `high` | Remote script piped to shell in Dockerfile | `RUN` pipes `curl`/`wget` directly into a shell. |
| `PRL023` | `high` | Secret-like ENV or ARG in Dockerfile | `ENV`/`ARG` key looks like a password/token/API key. |
| `PRL024` | `medium` | Remote URL used with ADD in Dockerfile | `ADD` fetches an unverified remote HTTP/HTTPS URL. |
| `PRL025` | `high` | Unpinned GitHub Action reference | `uses:` references a mutable tag/branch instead of a 40-char commit SHA or `@sha256:` digest. |
| `PRL026` | `high` | Remote script piped to shell in workflow | `run:` pipes `curl`/`wget` directly into a shell. |
| `PRL027` | `critical` | Unsafe `pull_request_target` checkout | Checks out untrusted PR head ref/SHA inside `pull_request_target`. |
| `PRL028` | `high` | Overly broad workflow permissions | Grants `permissions: write-all`. |

---

## CLI options

| Option | Description |
| :--- | :--- |
| `--base <ref>` / `--head <ref>` | Git refs to diff (auto-detected if omitted). |
| `--from <file>` / `--to <file>` | Compare explicit lockfiles without git. |
| `--audit [file...]` | Audit current lockfile snapshot(s) without diffing. |
| `--all` | Run lockfile + typosquat + `--scan-code` + `--scan-iac` (stays offline). |
| `--only-new` | In diff mode, only check added/changed packages for OSV/license/code/typosquat. |
| `--format <fmt>` | `text` (default), `markdown`, `json`, `sarif` (2.1.0), `cyclonedx` (1.5), or `html` (standalone offline dashboard). |
| `--output <file>` | Write formatted report to a file. |
| `--sbom <file>` | Write a CycloneDX 1.5 SBOM alongside the primary report. |
| `--fail-on <sev>` | Exit `1` on `>=` severity: `critical`, `high` (default), `medium`, `low`, or `none`. |
| `--allow-host <host>` | Extra trusted registry host (repeatable or comma-separated). |
| `--allowed-schemes <list>` | Restrict non-git URL schemes (e.g. `https`). |
| `--strict-registry` | Reject any registry host outside default + `--allow-host`. |
| `--block-git` / `--block-local` | Reject git or local filesystem dependencies. |
| `--deny-pkg <pat>` | Block package names or prefix globs (e.g. `@evil/*`). |
| `--deny-license <spdx>` | Block listed SPDX licenses. |
| `--allow-license <spdx>` | Allow only listed SPDX licenses. |
| `--osv` | Query live `api.osv.dev` for CVEs & `MAL-` advisories (opt-in network). |
| `--osv-db <path>` | Scan offline against local OSV JSON file or directory. |
| `--enrich` | Enrich CVEs with live CISA KEV & FIRST EPSS (opt-in network). |
| `--online` | Shorthand for `--osv --enrich`. |
| `--kev-file <file>` | Offline CISA KEV JSON file. |
| `--epss-file <file>` | Offline FIRST EPSS CSV or JSON file. |
| `--typosquat` | Check package names for probable typosquatting. |
| `--scan-code` | Statically inspect installed `node_modules` code and lifecycle scripts. |
| `--scan-iac` | Scan Dockerfiles, GitHub Actions, Terraform (`.tf`), Kubernetes manifests, and Helm charts. |
| `--image-tar <file.tar>` | Scan Docker/OCI image tarball OS layers (**Alpine APK** and **Debian/Ubuntu DPKG**). |
| `--reputation` | Query live npm/PyPI/crates.io registry metadata for age, yanked/deprecated, and publish spikes (opt-in network). |
| `--reputation-file <file>` | Offline registry reputation JSON snapshot. |
| `--reachability` | Classify OSV findings as `direct` vs `transitive` from JS/TS/Python/Go/Rust imports. |
| `--only-reachable` | Keep only directly imported OSV `PRL013` findings. |
| `--fix-plan <file>` | Write concrete per-ecosystem upgrade commands JSON to `<file>`. |
| `--apply-fixes` | Apply safe direct upgrades to `package.json` (never runs install automatically). |
| `--compliance <fw>` | Map findings to `soc2`, `iso27001`, or `nist` controls (`--compliance-out <file>` to save JSON). |
| `--sandbox` | Run hardened offline Docker/Podman dry-run (refuses host execution if unavailable). |
| `--sandbox-trace <file>` | Preload `src/sandbox-probe.cjs` inside hardened container to log file/net/DNS/process activity. |
| `--image <ref>` | Pull & scan a public OCI/Docker image directly (no Docker daemon needed, max 120 MB). |
| `--scan-secrets` | Scan workspace files for leaked API keys & private keys (always redacted). |
| `--init-watch` | Scaffold `.github/workflows/prlock-watch.yml` (daily cron + PR/push + SARIF upload). |
| `--open-fix-pr` | Create a branch, update `package.json`, and open a GitHub PR (`--dry-run` previews read-only). |
| `--webhook <url>` | Send Slack/Discord/JSON alert when findings meet `--fail-on`. |
| `--serve` / `--port <n>` | Launch loopback-only `127.0.0.1` local dashboard server (default port `4321`). |
| `--ignore <rule>` / `--ignore-pkg <name>` | Ignore specific rule IDs or package names. |
| `--config <file>` | Explicit config path (defaults to `.prlockrc.json`). |
| `--recursive` | Discover lockfiles and Dockerfiles in subdirectories. |
| `--no-color` | Disable ANSI colors (`NO_COLOR` is also respected). |

**Exit codes:** `0` pass, `1` finding met `--fail-on` threshold, `2` invalid usage/parse/git/network error.

---

## Configuration (`.prlockrc.json`)

```json
{
  "failOn": "high",
  "format": "text",
  "allowedHosts": ["npm.pkg.github.com"],
  "allowedSchemes": ["https"],
  "strictRegistry": true,
  "blockGit": false,
  "denyPackages": ["@evil/*"],
  "denyLicenses": ["GPL-3.0-only", "AGPL-3.0-only"],
  "ignoreRules": ["PRL007", "PRL009"],
  "ignorePackages": ["internal-tooling"],
  "typosquat": true,
  "scanCode": true,
  "scanIac": true
}
```

---

## GitHub Actions

Pin actions to full commit SHAs in production workflows.

```yaml
name: Supply-Chain Security
on:
  pull_request:

permissions:
  contents: read

jobs:
  prlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<40-char-sha> # v4
        with:
          fetch-depth: 0
      - uses: ShroudBean/prlock@<40-char-sha> # v0.2.0
        with:
          base: origin/${{ github.base_ref }}
          head: HEAD
          all: 'true'
          osv: 'true'
          enrich: 'true'
          only-new: 'true'
          sbom: sbom.cdx.json
          format: markdown
          fail-on: high
```

---

## Programmatic API

Full TypeScript declarations are bundled in `index.d.ts`, exporting lockfile parsing (`parseLockfile`), diff/audit (`diffLockfiles`, `auditLockfile`, `checkPolicyRisks`), OSV/KEV/EPSS (`loadOsvDatabase`, `queryOsvOffline`, `queryOsvOnline`, `buildOsvFindings`), behavior (`detectTyposquat`, `scanInstalledPackages`), IaC (`scanDockerfile`, `scanWorkflow`, `scanIacWorkspace`), CycloneDX SBOM (`buildPurl`, `buildCycloneDxSbom`), and formatters (`formatReport`, `formatText`, `formatMarkdown`, `formatJson`, `formatSarif`).

---

## Honest Scope & Limitations

- **Zero-dependency CLI boundaries (honest):** `prlock v0.4.0` scans **OCI/Docker tarballs** for Alpine APK and Debian/Ubuntu DPKG OS packages, Terraform/Kubernetes/Helm IaC, JS AST indirection, registry reputation, reachability, fix plans, compliance controls, and optional hardened Docker/Podman dry-runs — it does **not** include RPM BerkeleyDB/SQLite parsing, a hosted multi-tenant SaaS server (SSO/RBAC/Jira/Slack), or commercial 24/7 SLAs (export `--format sarif` for GitHub Security tab or `--format cyclonedx` for Dependency-Track).
- **Heuristic behavior analysis vs hosted threat intel:** `--scan-code` and `--typosquat` run fast static checks locally without any account or telemetry, which catches common malicious patterns but cannot replace dynamic sandboxing or full-registry graph analysis.
- **Installed source scanning scope:** `--scan-code` statically inspects JS `node_modules/`, Python `.venv`/`venv` site-packages (and local `setup.py`), and Rust cached crates under `$CARGO_HOME/registry/src` (`build.rs` and proc-macros). Go module source scanning is not yet implemented.
- **License coverage:** reads `license` from `package-lock.json` v2/v3, installed JS `package.json`, Python `.dist-info/METADATA`, and Rust `Cargo.toml` when `--scan-code` runs.
- **Supported lockfiles:** `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9/v13 multi-doc), `yarn.lock` (v1 Classic & Berry v2/v3/v4), `Cargo.lock` (v3/v4), `uv.lock`, `poetry.lock`, and `go.sum`.

## Development

```bash
npm test
npm run pack:check
```

## License

[MIT](./LICENSE)
