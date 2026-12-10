# Contributing

Thanks for helping. `agy-autogate` maintains three zero-dependency implementations (Go, Node.js, and
Python) plus an Antigravity plugin bundle that all enforce identical policy semantics from
[`policy.json`](policy.json).

## Prerequisites

- Go 1.22+ (for `go/` binary and unit tests)
- Node.js 18+ (for `node/autogate.mjs` and `plugin/`)
- Python 3.10+ (for `python/autogate.py` and `tests/conformance.py`)
- `pyright` (strict type checking for Python files; CI pins `pyright` via `npx`)
- `agy` CLI (optional locally, used by `make validate-plugin`)

## Local checks

Run the full verification suite before opening a pull request:

```sh
make check             # Sync check, gofmt, go vet, Go race tests, Node syntax, Python compile, cross-runtime conformance
make validate-plugin   # Strict Antigravity plugin validation (requires agy CLI)
pyright                # Strict type check via root pyrightconfig.json (0 errors, 0 warnings)
```

If you edit [`policy.json`](policy.json) or [`node/autogate.mjs`](node/autogate.mjs), run:

```sh
make sync-policy
```

CI verifies that `go/default_policy.json`, `plugin/scripts/autogate.json`, and
`plugin/scripts/autogate.mjs` have no drift from their source files.

## Conventions

- **Three-runtime parity**: every behavioral change in policy parsing, path normalization, shell
  tokenization, deletion/VCS guards, transcript projection, or Decisions API evaluation must land
  in Python, Node.js, and Go in the same pull request, backed by a conformance test in
  [`tests/conformance.py`](tests/conformance.py).
- **Zero third-party dependencies**: all three runtimes use standard libraries only so every target
  remains single-file or standalone-binary deployable.
- **Fail closed**: hooks must exit `0` and emit a valid JSON decision on every error path. Never
  let an unhandled exception or non-zero exit cause Antigravity to fail open.
- **Strict typing**: Python code must pass `pyright` with `"typeCheckingMode": "strict"` with zero
  errors, zero warnings, and no `# type: ignore` suppressions.
- **Terse, why-only comments**: keep comments factual and explain invariants or non-obvious edge
  cases rather than restating code.
- **No emojis** in code, docs, or commit messages.

## Commits and pull requests

- Use conventional commit subjects: `feat(guards): ...`, `fix(node): ...`, `docs: ...`,
  `ci: ...`, `test: ...`.
- Keep pull requests focused and include a failing test first for bug fixes.
- Update [`CHANGELOG.md`](CHANGELOG.md) under `## [Unreleased]` for user-visible changes.
- All required checks are aggregated under the single `CI passed` status check in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml). If you add a new CI job, add it to the
  `passed` job's `needs` list in the same commit.

## Releases

Releases are cut from tagged commits on `main`:

1. Bump `"version"` in [`plugin/plugin.json`](plugin/plugin.json) and move entries in
   [`CHANGELOG.md`](CHANGELOG.md) from `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`.
2. Merge the release prep PR to `main` after `CI passed` succeeds.
3. Tag and push `vX.Y.Z`:
   ```sh
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. [`.github/workflows/release.yml`](.github/workflows/release.yml) runs the full CI workflow,
   verifies the tag matches `plugin/plugin.json`, builds cross-platform Go binaries and
   `autogate-plugin-vX.Y.Z.zip`, scans staged assets with `gitleaks`, verifies `SHA256SUMS.txt`,
   generates GitHub build provenance attestations, and publishes the GitHub Release.

## Reporting bugs and security issues

Use the issue templates for bugs and feature requests. For security vulnerabilities, follow
[`SECURITY.md`](SECURITY.md). Do not open a public issue.
