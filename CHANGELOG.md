# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - 2026-12-26

### Fixed
- **Go `go.sum` strict registry (`PRL004`, `src/parsers.js`):** use `proxy.golang.org` as the download host instead of treating module import domains (e.g. `go.yaml.in/yaml/v2`) as unauthorized registry hosts (eliminated 271/303 false positives on `go.sum`).
- **Yarn descriptor unquoting (`PRL008`, `src/parsers.js`):** strip outer quotes before splitting comma-separated descriptors so package names no longer leak a stray leading `"` (e.g. `"fsevents@2.3.3`).
- **Typosquatting allowlist (`PRL014`, `src/behavior.js`):** added `KNOWN_LEGIT_PACKAGES` covering verified sibling packages caught across 809 real repos (`preact`, `color`, `dargs`, `crypt`, `react-rnd`, `semiver`, `mquery`, `vargs`, `minimost`, `tslint`, `hypher`, `base62`, `manyhow`, `cbindgen`, `iter_tools`, `pyaml`).
- **Baseline audit duplicate dedup (`PRL009`, `src/analyze.js`):** emit at most one `PRL009` finding per package in `--audit` mode instead of `N-1` redundant rows (dropped 13,132 → 8,652 across 210 repos).
- **Secret scanner perf & accuracy (`PRL041`, `src/secrets.js`):** added whole-file pre-filter regex, skipped `test`/`tests`/`__tests__`/`fixtures`/`testdata` and `.svg`/`.map`/`.lock`/`.sum`/`.csv`/`.tsv`/`.snap` files (matching JSDoc), and skipped repeated-character dummy placeholders like `sk-xxxx...`.
- **Go reachability (`src/reachability.js`):** replaced quoted-string regex with a comment-stripping Go `import` / `import (...)` parser so non-import string literals are no longer marked as direct imports.
- **Python `setup.py` detection (`PRL031`, `src/behavior.js`):** detect `b64decode`/`fromhex`/`codecs.decode` inside `os`/`subprocess` calls and scan root `setup.py` in `uv`/`poetry` repos even without `.venv`.
- **IaC false positives (`PRL023`/`PRL036`, `src/iac.js`):** ignore `*_FILE`/`*_PATH`/`*_DIR` Dockerfile secret-path env vars and Terraform IMDSv2 `http_tokens = "required"` metadata config.
- **JS lexical scope tracking (`PRL033`, `src/ast.js`):** added block/function scope stack with `catch (e)` and local redeclaration shadowing and destructuring brace handling.
- **Network retries & timeouts (`src/registry.js`, `src/osv.js`, `src/reputation.js`):** added exponential-backoff retries on transient errors/`429`/`5xx`, raised blob timeout to `60s`, OSV to `25s` (with partial-batch tolerance and non-fatal KEV/EPSS warnings), and reputation to `10s` at concurrency `6`.
- **Sandbox CLI UX (`bin/prlock.js`):** allow `--sandbox` / `--sandbox-trace` standalone outside git repos so missing Docker/Podman is reported clearly.
- **Docs (`README.md`):** synced rule range (`PRL001`–`PRL041`) and version references.

## [0.5.0] - 2026-12-25

### Added
- **Continuous monitoring, webhooks & auto-fix PRs (`src/watch.js`):** `--init-watch` scaffolds `.github/workflows/prlock-watch.yml` (daily cron + PR/push + SARIF upload to GitHub Security tab), `--webhook <url>` sends Slack/Discord/JSON alerts when findings meet `--fail-on`, and `--open-fix-pr` (with `--dry-run`) creates a branch, updates `package.json`, and opens a GitHub Pull Request via REST API.
- **Redacted secret scanner (`src/secrets.js`, `--scan-secrets`, `PRL041`):** scans source/config files for AWS, GitHub, OpenAI, Anthropic, Slack, Stripe, Google keys, and PEM private keys — always masking values (`AKIA****ABCD`).
- **Direct OCI/Docker Registry v2 image puller (`src/registry.js`, `--image <ref>`):** pulls public image manifests & layers directly via `fetch` (no Docker daemon required, bounded to 120 MB) into the zero-dep APK/DPKG OS-layer scanner.
- **Docker Compose & AWS CloudFormation IaC (`src/iac.js`, `PRL040`):** detects privileged/host namespaces, `docker.sock` mounts, exposed DB/SSH ports, public S3 ACLs, `0.0.0.0/0` ingress, and disabled encryption.
- **Dynamic sandbox behavior probe (`src/sandbox-probe.cjs`, `--sandbox-trace <script>`):** preloads a spy inside a hardened, network-disabled, read-only container logging attempted sensitive file reads, child-process spawns, network connects, and DNS lookups as `PRL039`.
- **Loopback-only local dashboard server (`src/server.js`, `--serve [--port 4321]`):** binds strictly to `127.0.0.1`, serving the HTML report with `/api/report` and `POST /api/rescan`.

## [0.4.0] - 2026-12-25

### Added
- **JS lexical tokenizer & AST-level indirection analyzer (`src/ast.js`, `PRL033`):** comment/string/regex-aware JS lexer detecting aliased dangerous globals (`const e = eval; e(x)`), destructured global aliases, computed member calls on global containers (`globalThis[k]()`), and dynamic non-literal `import(expr)`.
- **Registry reputation & ownership signals (`src/reputation.js`, `PRL034`–`PRL035`):** offline `--reputation-file` or opt-in live `--reputation` querying npm, PyPI, and crates.io for newly created packages (`< 14 days`), deprecated/yanked versions, missing repo metadata, and 7-day publish spikes.
- **OCI/Docker image OS-layer scanner (`src/image.js`, `--image-tar`):** pure-JS POSIX `ustar` tar reader + built-in `node:zlib` inspecting `docker save` / OCI tarballs (handling `.wh.` whiteouts and `/etc/os-release`) for **Alpine APK** and **Debian/Ubuntu DPKG** packages with OSV scanning and `pkg:apk`/`pkg:deb` CycloneDX purls.
- **Terraform, Kubernetes & Helm IaC scanning (`src/iac.js`, `PRL036`–`PRL038`):** detects public `0.0.0.0/0` SSH/RDP/DB ingress, disabled encryption, public S3 ACLs, wildcard IAM, hardcoded secrets, privileged containers, host namespaces, root execution, privilege escalation, and unpinned images.
- **Static reachability, fix plans & compliance mapping (`src/reachability.js`):** `--reachability` / `--only-reachable` source import mapping (JS/TS/Python/Go/Rust), `--fix-plan <file>` and opt-in `--apply-fixes` (`package.json`), and `--compliance <soc2|iso27001|nist>` control reports.
- **Opt-in hardened container sandbox (`src/sandbox.js`, `--sandbox`, `PRL039`):** strictly isolated `--network=none --read-only --cap-drop=ALL --user=65534:65534` dry-run via Docker/Podman when installed; refuses to execute untrusted packages on the host.

## [0.3.0] - 2026-12-25

### Added
- **3 new lockfile ecosystems (`src/parsers.js`):** added `yarn.lock` (both Yarn v1 Classic and Yarn Berry v2/v3/v4 YAML), `poetry.lock` (TOML with per-artifact hashes), and `go.sum` (module zip + `/go.mod` hash tracking), with OSV ecosystem mappings (`npm`, `PyPI`, `Go`) and CycloneDX `purl`/Go `h1:` hash conversion.
- **Static JS deobfuscation (`src/behavior.js`, `PRL030`):** folds `\xNN` / ASCII `\u00NN` escapes, chained string concatenations, `['a','b'].join('')`, numeric `String.fromCharCode`, bracket property access on globals/objects (including `process.env['KEY']`), and printable base64 `Buffer.from`/`atob` literals to expose concealed `eval`, `Function`, `child_process`, secret env reads, credential paths, webhooks, and `curl | sh`.
- **Python & Rust static source scanning (`src/behavior.js`, `PRL031`–`PRL032`):** extends `--scan-code` to Python (`.venv`/`venv` site-packages and local `setup.py`, plus `.dist-info/METADATA` license enrichment) and Rust (`$CARGO_HOME/registry/src` `build.rs` and proc-macro `src/lib.rs`, plus `Cargo.toml` license enrichment).
- **Standalone offline HTML report (`src/html.js`, `--format html`):** single self-contained HTML dashboard (zero external fonts/scripts/CDN calls) with graphite dark/light theme, severity distribution bar, ecosystem breakdown, live search/filter sidebar, expandable remediation rows with `PRLxxx` keycaps, KEV/EPSS meta tags, and collapsible package-changes ledger.

## [0.2.0] - 2026-12-25

### Added
- **OSV-Scanner module (`src/osv.js`):** offline local OSV JSON DB scanning (`--osv-db`) and opt-in live `api.osv.dev` batch lookups (`--osv` / `--online`), detecting both CVEs (`PRL013`) and `MAL-` malicious packages (`PRL012`), plus **CISA KEV** and **FIRST EPSS** enrichment (offline `--kev-file` / `--epss-file` or live `--enrich`).
- **Socket-style behavior & typosquat module (`src/behavior.js`):** built-in popular-package typosquatting detection across npm, Cargo, and PyPI (`PRL014`) and static, non-executing `node_modules` inspection (`--scan-code`) for suspicious lifecycle scripts (`PRL015`), env/credential exfiltration combos (`PRL016`), dynamic exec/obfuscation (`PRL017`), and raw IP/webhook endpoints (`PRL018`), while enriching SPDX licenses from installed `package.json`.
- **Policy gating (`lockfile-lint` & `dependency-review`):** `--allowed-schemes`, `--strict-registry`, `--block-git`, `--block-local`, `--only-new` diff scoping, SPDX expression-aware `--deny-license` / `--allow-license` (`PRL019`), and `--deny-pkg` glob gating (`PRL029`). Preserves `license` from `package-lock.json` v2/v3.
- **Trivy-style IaC scanner (`src/iac.js`):** scans `Dockerfile` (multi-stage aware, `PRL020`–`PRL024`) and `.github/workflows/*.yml|yaml` (SHA pinning, `curl | sh`, `pull_request_target` head checkout, `write-all`, `PRL025`–`PRL028`).
- **CycloneDX 1.5 SBOM export (`src/sbom.js`):** `--format cyclonedx` and `--sbom <file>` with spec-compliant `purl`s, converted SRI/hex hashes, licenses, and KEV/EPSS-enriched vulnerabilities.
- **Unified `--all` flag** (offline by default: lockfile + typosquat + `--scan-code` + `--scan-iac`), updated `action.yml` inputs, SARIF line-number support, TypeScript declarations, and unit/CLI integration tests.

## [0.1.1] - 2026-12-25

### Fixed
- **pnpm multi-document & lockfile v13 support:** fixed `snapshots` overwriting `packages` entries across `---` separators (which produced `undefined@undefined` on multi-doc `vuejs/core` lockfiles) and added parsing for pnpm v12+ `lockfileVersion: "13.0"` relaxed-JSON second documents with trailing commas (fixing `vitejs/vite` parsing from 17 to 1,331 packages).
- **npm workspace & bundled entries:** skip non-`node_modules/` workspace entries in `package-lock.json` v2/v3, preserve `inBundle`, and avoid `PRL008` audit noise on unresolved entries (eliminating 791 false positives on `npm/cli`'s lockfile while keeping diff checks and `PRL005` strict).
- **Ecosystem-aware `PRL003` hints:** reference `.cargo/config.toml` for Cargo and `pyproject.toml`/`uv.toml` for uv instead of `.npmrc`.
- **Hardening across parsers, redaction, git, and CLI:** merge multi-doc pnpm entries instead of overwriting fields, index snapshot build flags in `O(1)` per package, preserve `[[package]]` across `[package.*]` sub-tables in TOML, track escaped backslashes in YAML/TOML quotes, support `git+ssh://git@host:org/repo` syntax, broaden URL secret redaction (including malformed-URL fallback), add `Modified` column to Markdown summaries, handle non-ASCII git paths via `core.quotepath=false`, and reject mismatched `--from`/`--to` ecosystems.

## [0.1.0] - 2026-12-25

### Added
- Zero-dependency parsers for `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9), `Cargo.lock`, and `uv.lock`.
- Supply-chain risk rules `PRL001`–`PRL011` covering same-version integrity changes, new install scripts, host/origin switches, insecure/non-registry sources, removed/weakened hashes, downgrades, major version jumps, missing hashes, duplicate versions, unpinned git dependencies, and embedded URL credentials (redacted).
- CLI with auto-detected git diffs, explicit `--from`/`--to`, baseline `--audit`, and `.prlockrc.json` config support.
- Formatters for `text`, `markdown`, versioned `json`, and `sarif` (SARIF 2.1.0).
- Programmatic ESM API with bundled `index.d.ts` declarations.
- Composite GitHub Action (`action.yml`) and CI/publish workflows.
