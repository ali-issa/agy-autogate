# Security Policy

## Supported versions

Only the latest minor release on `main` receives security fixes.

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"), which reaches the maintainer directly.

Include the affected runtime (`plugin/`, `go/`, `node/`, or `python/`), version, AutoGate mode
(`interactive` or `unattended`), and a minimal stdin JSON reproduction if you have one. You will
receive an acknowledgement within seven days. Confirmed fixes ship as a patch release with a
GitHub Security Advisory; reporters are credited unless they request anonymity.

## Verifying a release

Every release archive (`autogate-plugin-v*.zip`) and prebuilt Go binary is built by this
repository's release workflow on a commit that passed CI, scanned with `gitleaks`, published with
`SHA256SUMS.txt`, and signed with GitHub build provenance attestations. Verify downloaded release
artifacts before running them:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <downloaded-artifact> --repo ali-issa/agy-autogate
```

## Scope

AutoGate acts as a security boundary on Antigravity `PreToolUse` hook invocations. Reports we care
about most:

- **Fail-open defects**: any malformed input, missing environment variable, network failure, or
  unexpected Decisions API response that returns `auto_approve` or exits non-zero instead of
  returning `error_decision` (`force_ask` / `deny`) with exit code `0`.
- **Path normalization bypasses**: symlinks, case differences, trailing dots/spaces, NTFS alternate
  data streams, or traversal sequences that bypass `blocked_basenames` (`.env`), user config file
  protection (`~/.gemini/config/autogate.json`), or workspace / protected-path edit checks.
- **Shell tokenizer and pipeline bypasses**: command substitutions, redirections, quoting edge
  cases, flag smuggling, or compound shell forms (`;`, `&&`, `||`, `|`, `&`, subshells, brace
  groups) that slip past the read-only fast-allow or destructive `rm`/`git`/`gh` guards.
- **Prompt injection and transcript spoofing**: tool output (`GENERIC`), assistant prose, or
  unescaped newlines reaching the Decisions API input in a way that forges user approval turns.
- **Circuit breaker bypasses**: any fast path that approves a call or resets consecutive denials
  while the conversation breaker is tripped.
- **Unrecoverable deletion bypasses**: deletion commands that remove uncommitted user work,
  untracked non-agent files, wildcards, or out-of-workspace targets without gating.

## Out of scope

- Misconfiguration of Antigravity itself (such as setting `toolPermission` to `"always-proceed"`).
- Probabilistic misclassification by `gemini-decision-1` on novel natural-language edge cases that
  are not deterministic guard bypasses (still welcome as normal bug reports or policy tuning PRs).
