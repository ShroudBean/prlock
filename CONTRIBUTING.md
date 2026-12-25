# Contributing to prlock

Thanks for helping make lockfile reviews safer!

## Principles

- **Zero runtime dependencies.** Every parser, rule, and formatter runs purely on Node.js built-ins (`>= 18`).
- **Low false positives.** Prefer deterministic checks backed by real lockfile metadata over noisy heuristics.
- **Never leak secrets.** Redact credentials from URLs before returning or printing findings.

## Local setup

```bash
git clone https://github.com/ShroudBean/prlock.git
cd prlock
npm test
```

## Adding a rule or parser

1. Add parser or rule logic in `src/parsers.js` or `src/analyze.js`.
2. Add or update fixtures under `test/fixtures/`.
3. Cover both **positive detection** and **no false positives** in `test/*.test.js`.
4. Document the rule ID, severity, and trade-offs in `README.md` and `index.d.ts` if types change.
5. Run `npm test && npm run pack:check` before opening a PR.
