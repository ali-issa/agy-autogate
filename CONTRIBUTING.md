# Contributing

Thanks for helping. `agy-autogate` is authored in modular strict TypeScript under [`src/`](src/) and
bundled into a single zero-dependency Node 18+ script at
[`plugin/scripts/autogate.mjs`](plugin/scripts/autogate.mjs) with default policy at
[`plugin/scripts/autogate.json`](plugin/scripts/autogate.json).

## Prerequisites

- Node.js 22.12+ (for local dev tooling; the built plugin bundle targets Node 18+)
- `pnpm` 12+ (`packageManager` in [`package.json`](package.json))
- `agy` CLI (optional locally, used by `pnpm run validate:plugin`)

## Local checks

Run the full verification suite before opening a pull request:

```sh
pnpm install
pnpm run build            # Bundle src/ -> plugin/scripts/autogate.mjs
pnpm run check            # Bundle sync, knip, oxfmt --check, oxlint --deny-warnings, tsc --noEmit
pnpm run test:coverage    # Vitest unit + E2E tests (>= 90% statements/branches/functions/lines)
pnpm run validate:plugin  # Strict Antigravity plugin validation (requires agy CLI)
```

If you change `src/` or [`plugin/scripts/autogate.json`](plugin/scripts/autogate.json), run
`pnpm run build` and commit the updated
[`plugin/scripts/autogate.mjs`](plugin/scripts/autogate.mjs). CI verifies that the committed bundle
matches a fresh build byte-for-byte.

To benchmark policy or threshold changes against the live Gemini Decisions API:

```sh
pnpm run eval:live
```

## Conventions

- **Zero runtime dependencies**: `plugin/scripts/autogate.mjs` must use Node built-ins only so
  `agy plugin install` works with no runtime install step on Node 18+.
- **Fail closed**: hooks must exit `0` and emit a valid JSON decision on every error path. Never let
  an unhandled exception or non-zero exit cause Antigravity to fail open.
- **Strict TypeScript and lint**: all code must pass `tsc --noEmit` (TypeScript 7 with `strict`,
  `isolatedDeclarations`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, and
  `erasableSyntaxOnly`), `oxlint --deny-warnings` (type-aware via `oxlint-tsgolint`), `oxfmt`, and
  `knip` with zero errors and zero warnings.
- **Keep modules small**: keep source modules under 300 lines with shallow control flow.
- **Terse, why-only comments**: keep comments factual and explain invariants or non-obvious edge
  cases rather than restating code.
- **No emojis** in code, docs, or commit messages.

## Commits and pull requests

- Use conventional commit subjects: `feat(guards): ...`, `fix(paths): ...`, `docs: ...`, `ci: ...`,
  `test: ...`.
- Keep pull requests focused and include a failing test first for bug fixes.
- Update [`CHANGELOG.md`](CHANGELOG.md) under `## [Unreleased]` for user-visible changes.
- All required checks are aggregated under the single `CI passed` status check in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml). If you add a new CI job, add it to the
  `passed` job's `needs` list in the same commit.

## Releases

Releases are cut from tagged commits on `main`:

1. Bump `"version"` in [`plugin/plugin.json`](plugin/plugin.json) and `package.json`, and move
   entries in [`CHANGELOG.md`](CHANGELOG.md) from `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`.
2. Merge the release prep PR to `main` after `CI passed` succeeds.
3. Tag and push `vX.Y.Z`:
   ```sh
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. [`.github/workflows/release.yml`](.github/workflows/release.yml) runs the full CI workflow,
   verifies the tag matches `plugin/plugin.json`, builds `autogate-plugin-vX.Y.Z.zip`, scans staged
   assets with `gitleaks`, verifies `SHA256SUMS.txt`, generates GitHub build provenance
   attestations, and publishes the GitHub Release.

## Reporting bugs and security issues

Use the issue templates for bugs and feature requests. For security vulnerabilities, follow
[`SECURITY.md`](SECURITY.md). Do not open a public issue.
