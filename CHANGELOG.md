# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
