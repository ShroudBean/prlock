# prlock

[![CI](https://github.com/ShroudBean/prlock/actions/workflows/ci.yml/badge.svg)](https://github.com/ShroudBean/prlock/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/prlock.svg)](https://www.npmjs.com/package/prlock)
[![dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Zero-dependency lockfile PR risk auditor for **npm**, **pnpm**, **Cargo**, and **uv**.

Turns 10,000-line lockfile diffs into a concise, deterministic supply-chain risk report—locally, in CI, in GitHub PR summaries, or as **SARIF 2.1.0**.

- **Zero runtime dependencies** — tiny, instant, offline-first, and auditable.
- **4 ecosystems, 1 CLI** — `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9/v13 multi-doc), `Cargo.lock` (v3/v4), and `uv.lock`.
- **Actionable signal, low noise** — catches same-version integrity changes, new install scripts, registry host switches, weakened/removed hashes, unpinned git refs, downgrades, and leaked URL credentials.
- **Secret-safe** — automatically redacts embedded userinfo and token query parameters before printing.

---

## Quick start

```bash
# Auto-detect dirty lockfile changes in working tree (or diff against main)
npx prlock

# Explicit git range (CI / PR review)
npx prlock --base origin/main --head HEAD

# Compare two files outside git
npx prlock --from old-package-lock.json --to new-package-lock.json

# Audit a lockfile baseline (no diff required)
npx prlock --audit Cargo.lock
```

> **Node requirement:** Node.js `>= 18.0.0`

### Example output

```text
package-lock.json [origin/main -> HEAD]
  Packages: +3 added, -1 removed, ↑2 upgraded, ↓1 downgraded, +1 duplicate, ~2 modified, 0 unchanged
  Risks: 16 (2 critical, 10 high, 3 medium, 1 low)

  CRITICAL PRL001  express@4.19.2 kept the same version but its integrity hash changed.
           Hint: Verify the tarball against the official registry; same-version hash changes signal republishing or tampering.
  CRITICAL PRL001  lodash@4.17.21 kept the same version but its integrity hash changed.
           Hint: Verify the tarball against the official registry; same-version hash changes signal republishing or tampering.
  HIGH     PRL002  express (4.19.2 -> 4.19.2) newly enabled install/build scripts.
           Hint: Review the added preinstall/install/postinstall scripts in the new version before merging.
  HIGH     PRL003  express switched source host from "registry.npmjs.org" to "evil.example.com".
           Hint: Confirm this registry change is intentional and not caused by a stray .npmrc or dependency confusion.
```

---

## Rules

| ID | Severity | Title | What it detects |
| :--- | :--- | :--- | :--- |
| `PRL001` | `critical` | Same-version integrity change | Package kept the exact same version while its hash changed (for `uv.lock`, checks per-artifact hashes so adding a platform wheel does not false-positive). |
| `PRL002` | `high` | New install script | Package added or changed to `hasInstallScript: true` (npm) or `requiresBuild: true` (pnpm). |
| `PRL003` | `high` | Registry or source host changed | Package switched download host or source type (e.g., registry → custom mirror or git). |
| `PRL004` | `high` | Insecure or non-registry source | Plaintext `http://` (non-localhost), direct tarball URL outside allowed hosts, or local filesystem path. |
| `PRL005` | `high` | Integrity hash removed or weakened | Cryptographic hash dropped or downgraded (e.g., `sha512` → `sha1`). |
| `PRL011` | `high` | Embedded credential in resolved URL | Resolved URL contains `user:pass@` or a secret-like query parameter (`token`, `api_key`, etc.). Always redacted in output. |
| `PRL006` | `medium` | Package downgraded | Package moved to an older version (semver and PEP 440 aware). |
| `PRL007` | `medium` | Major version jump | Package jumped across major versions. |
| `PRL008` | `medium` | Missing integrity hash | Non-local, non-git package has no cryptographic hash or checksum. |
| `PRL010` | `medium` | Unpinned git dependency | Git dependency uses a mutable branch/tag instead of a full commit SHA. |
| `PRL009` | `low` | Duplicate version introduced | Adds an extra version of an already-present package. |

---

## CLI options

| Option | Description |
| :--- | :--- |
| `--base <ref>` | Git base ref to compare against (auto-detected if omitted). |
| `--head <ref>` | Git head ref (defaults to working tree if dirty, otherwise `HEAD`). |
| `--from <file>` / `--to <file>` | Compare two explicit lockfile paths without git. |
| `--audit [file...]` | Audit current lockfile snapshot(s) without diffing. |
| `--format <fmt>` | `text` (default), `markdown`, `json`, or `sarif` (SARIF 2.1.0). |
| `--output <file>` | Write formatted output to a file instead of stdout. |
| `--fail-on <sev>` | Exit `1` on `>=` severity: `critical`, `high` (default), `medium`, `low`, or `none`. |
| `--allow-host <host>` | Extra trusted registry host (repeatable or comma-separated). |
| `--ignore <rule>` | Rule ID(s) to ignore, e.g. `PRL007,PRL009`. |
| `--ignore-pkg <name>` | Package name(s) to ignore. |
| `--config <file>` | Explicit config file path (defaults to `.prlockrc.json`). |
| `--recursive` | Discover lockfiles in subdirectories during `--audit`. |
| `--no-color` | Disable ANSI colors (`NO_COLOR` is also respected). |

**Exit codes:** `0` pass, `1` finding met `--fail-on` threshold, `2` invalid usage/parse/git error.

---

## Configuration (`.prlockrc.json`)

```json
{
  "failOn": "high",
  "format": "text",
  "allowedHosts": ["npm.pkg.github.com", "packages.internal.example"],
  "ignoreRules": ["PRL007", "PRL009"],
  "ignorePackages": ["internal-tooling"]
}
```

---

## GitHub Actions

### Drop-in PR check (Step Summary + failure gate)

```yaml
name: Lockfile Risk Check
on:
  pull_request:

jobs:
  prlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ShroudBean/prlock@v0.1.0
        with:
          base: origin/${{ github.base_ref }}
          head: HEAD
          format: markdown
          fail-on: high
```

### Upload SARIF 2.1.0 to GitHub Code Scanning

```yaml
      - uses: ShroudBean/prlock@v0.1.0
        with:
          base: origin/${{ github.base_ref }}
          head: HEAD
          format: sarif
          output: prlock.sarif
          fail-on: none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: prlock.sarif
```

---

## Programmatic API

Full TypeScript declarations are bundled in `index.d.ts`.

```js
import { parseLockfile, diffLockfiles, formatMarkdown, shouldFail } from 'prlock';

const before = parseLockfile(oldContent, 'package-lock.json');
const after = parseLockfile(newContent, 'package-lock.json');
const report = diffLockfiles(before, after, { file: 'package-lock.json' });

console.log(formatMarkdown([report]));
if (shouldFail([report], 'high')) process.exit(1);
```

---

## Development & Publishing

```bash
npm test
npm run pack:check
```

Before publishing to npm:
1. Run `npm login` and `npm publish --access public` (or push a `v0.1.0` tag after configuring `NPM_TOKEN` for `.github/workflows/publish.yml`).

## Limitations

- `prlock` performs static, offline diff and policy checks on lockfile metadata. It does **not** fetch remote advisories (pair it with `npm audit`, `cargo audit`, `pip-audit`, or OSV-Scanner for CVE lookup).
- For `pnpm-lock.yaml`, install-script detection relies on `requiresBuild` / `hasInstallScript` fields when recorded in the lockfile.
- Does not yet parse Yarn lockfiles (`yarn.lock`); contributions welcome.

## License

[MIT](./LICENSE)
