## Summary

<!-- What changes and why. Link the issue: Closes #N -->

## Checklist

- [ ] Behavioral parity maintained across Python, Node.js, and Go runtimes
- [ ] Tests added or updated (`go/main_test.go` and `tests/conformance.py`)
- [ ] `make check` and `make validate-plugin` pass locally (`pyright` strict 0 errors)
- [ ] `make sync-policy` run if `policy.json` or `node/autogate.mjs` changed
- [ ] `README.md`, `plugin/README.md`, and `CHANGELOG.md` updated for user-visible changes
