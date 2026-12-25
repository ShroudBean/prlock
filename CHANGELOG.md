# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Zero-dependency parsers for `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9), `Cargo.lock`, and `uv.lock`.
- Supply-chain risk rules `PRL001`–`PRL011` covering same-version integrity changes, new install scripts, host/origin switches, insecure/non-registry sources, removed/weakened hashes, downgrades, major version jumps, missing hashes, duplicate versions, unpinned git dependencies, and embedded URL credentials (redacted).
- CLI with auto-detected git diffs, explicit `--from`/`--to`, baseline `--audit`, and `.prlockrc.json` config support.
- Formatters for `text`, `markdown`, versioned `json`, and `sarif` (SARIF 2.1.0).
- Programmatic ESM API with bundled `index.d.ts` declarations.
- Composite GitHub Action (`action.yml`) and CI/publish workflows.
