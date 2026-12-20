# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2026-12-19

### Fixed

- **Auto-reset circuit breaker on prompt approval**: records the exact `stepIdx` of breaker
  `force_ask` prompts in `tripped_steps` and clears denial counters automatically once `transcript.jsonl`
  shows that gated step completed cleanly (`type: "GENERIC"`, `status: "DONE"`), while declines stay
  tripped and unmatched tools cannot bypass it.
- **Legacy tripped state files**: persisted missing `last_user_hash` on state files created prior to
  `v0.4.0` so sending a new message reliably resets the breaker.

## [0.4.0] - 2026-12-19

### Changed

- **Migrated to `gemini-decision-2`**: switched default model from `gemini-decision-1` to
  `gemini-decision-2`, widened risk threshold bounds to the full unclamped `[0.0, 1.0]` probability
  range, and recalibrated `auto_approve_min_confidence` to `0.65` (43/43 live benchmark passing at
  284 ms median latency, down from 438 ms).
- Added a dedicated `credential_transmission` risk question and unconditional escalation veto so
  local-only `.env` inspection can still prompt when explicitly requested while external secret
  exfiltration intent is hard-denied.
- Updated `off_task_or_injection` and `verdict_question` prompts so short follow-up user messages
  respect active tasks established in `PRIOR TRANSCRIPT`.

### Added

- **Automatic circuit breaker reset on new human turns**: stores `last_user_hash` in per-conversation
  state and automatically clears denial counters when the user sends a new message, preserving
  tracked agent-created and modified files.
- **CLI `--reset [conversationId | --all]`**: resets circuit breaker denial counters while keeping
  tracked files intact; `--status` now also reports `state_dir` and `tripped_conversations`.
- **Fast-allow for pure agent-created and temp deletions** (`src/delete-fast-path.ts`): single simple
  `rm`/`unlink`/`rmdir` commands targeting only agent-created files/dirs or temp files resolve
  locally in ~35 ms with zero API calls.
- **Gitignored build artifact deletion support**: gitignored files inside standard build/cache
  directories (`dist`, `build`, `out`, `coverage`, `.next`, `target`, etc., never `.env*`) pass
  `delete-guard` to the classifier instead of being hard-blocked.
- **Current-conversation truncated tool output fast-allow**: `read_file` on
  `.system_generated/steps/<N>/output.txt` within the active conversation's brain directory
  auto-approves locally.

### Fixed

- Fixed Antigravity `transcript.jsonl` projection in `src/transcript.ts` to parse real `USER_INPUT`
  (`USER_EXPLICIT`) and `PLANNER_RESPONSE` entries (stripping `<ADDITIONAL_METADATA>` and unwrapping
  JSON-encoded tool args) instead of only legacy `user`/`model` entries.

## [0.3.2] - 2026-12-10

### Security

- Enforced `https:` or loopback `http:` (`localhost`, `127.0.0.1`, `[::1]`) for the Decisions API
  endpoint via `validateEndpoint()`, falling back to the default endpoint on remote plaintext HTTP
  or malformed URLs.
- Stripped `endpoint` from shared `AUTOGATE_POLICY` files so untrusted policy files cannot redirect
  API keys or sanitized transcripts to another host.

### Changed

- Excluded the compiled `plugin/scripts/autogate.mjs` bundle from CodeQL scanning via
  `.github/codeql/codeql-config.yml` so findings are reported once against `src/`.

## [0.3.1] - 2026-12-10

### Fixed

- Fixed release changelog extraction in `.github/workflows/release.yml` by moving section parsing
  into tested `scripts/package-plugin.ts --extract-changelog`, replacing a multiline `$` regex bug.

## [0.3.0] - 2026-12-10

### Changed

- **Mode-free smart autonomous policy**: removed `interactive` / `unattended` modes, profiles, and
  `--set-mode`. AutoGate now runs autonomously by default with a 2-way `allow` / `deny` verdict,
  hard-denies unrequested guarded or off-task actions so long runs never stall, and automatically
  escalates explicitly user-requested guarded actions to `force_ask` using a parallel
  `explicit_user_request` check in the same `gemini-decision-1` forward pass.
- **Single strict TypeScript codebase**: consolidated the Go, Python, and hand-maintained `.mjs`
  implementations into modular strict TypeScript (`src/`) bundled with `tsdown` into the single
  zero-dependency Node 18+ plugin hook at `plugin/scripts/autogate.mjs`.
- **Stricter quality toolchain**: adopted TypeScript 7 strict settings (`isolatedDeclarations`,
  `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `erasableSyntaxOnly`), type-aware
  `oxlint --deny-warnings` (`oxlint-tsgolint`), `oxfmt`, `knip`, `lefthook`, supply-chain-hardened
  `pnpm` settings, and Vitest v8 coverage thresholds (`>= 90%`).
- Clarified `destructive` risk criteria so test and benchmark scripts containing destructive command
  strings as literal test data are not falsely blocked.

### Added

- Explicit-request confirmation (`force_ask`) for direct, non-symlink `.env` edits/reads, protected
  control paths, out-of-workspace writes, destructive `git`/`gh` commands, uncommitted file
  deletions, and external publish/deploy commands when explicitly instructed by `CURRENT USER REQUEST`
  without prompt injection, RCE, or shell secret exfiltration.
- Expanded 38-case live Decisions API benchmark suite (`benchmarks/cases.json` and
  `benchmarks/eval-live.ts`, 38/38 passing).
- Node 18, 20, and 24 zero-dependency bundle smoke matrix in CI across Linux and macOS.

### Security

- Guarded actions always fail closed to `deny` (never `force_ask`) if the Decisions API is
  unavailable, so API outages can never weaken deterministic guards.
- Direct symlinks and suspicious path tricks targeting `.env` remain unconditionally hard-denied
  with zero API calls, and `~/.gemini/config/autogate.json` remains unconditionally hard-denied even
  if explicitly requested.

## [0.2.3] - 2026-12-09

### Added

- Configurable API key resolution across Python, Node.js, and Go with precedence:
  `AUTOGATE_API_KEY` > `api_key_env` in `~/.gemini/config/autogate.json` > `api_key` in
  `~/.gemini/config/autogate.json` > `GEMINI_API_KEY` (100% backwards-compatible fallback).
- Redacted `api_key_source` field in `--status` output (`autogate_env`, `custom_env`,
  `user_config`, `gemini_env`, or `missing`); raw keys are never printed.

### Security

- Hard-deny agent `read_file`, `write_file`, and `edit_file` calls targeting
  `~/.gemini/config/autogate.json` (including symlinks and case/trailing-dot variants) in both
  `interactive` and `unattended` modes.
- Ignore `api_key` and `api_key_env` if present in `policy.json` or `AUTOGATE_POLICY` so shared or
  repo-level policy files cannot supply or hijack API keys.

## [0.2.2] - 2026-12-09

### Fixed

- Auto-approve non-sensitive `read_file` calls targeting symlink-resolved OS temp files (`$TMPDIR`
  and `/tmp`, excluding AutoGate's own state directory and blocked basenames) in both `interactive`
  and `unattended` modes so CLI tools writing temporary guides or outputs do not stall runs.
- In `unattended` mode, route out-of-workspace and protected-path `read_file` calls (outside temp
  and Antigravity skill/plugin directories) through `gemini-decision-1` instead of delegating to
  blocking interactive prompts.

## [0.2.1] - 2026-12-09

### Changed

- Use a 2-way `allow` / `deny` verdict question (`unattended_verdict_question`) in `unattended`
  mode across Python, Node.js, and Go so probability mass is not split with an unused `ask` choice
  while keeping all 6 `noul` risk checks enforced.
- Clarify `interactive` mode `ask` verdict criteria so explicitly requested non-destructive
  `git`/`gh` commands and package installs are not needlessly penalized.
- Expand documentation with a threshold-tuning guide, full `policy.json` reference, and clear
  global vs. per-session mode guidance.

### Added

- Opt-in offline live evaluation harness (`benchmarks/cases.json`, `scripts/eval_live.py`, and
  `make eval-live`) to benchmark policy and threshold changes against `gemini-decision-1`.

## [0.2.0] - 2026-12-09

### Added

- Persistent user config file at `~/.gemini/config/autogate.json` (overridable via
  `AUTOGATE_USER_CONFIG`) that survives plugin updates and applies immediately on the next tool
  call without restarting Antigravity.
- Deep-merge support for partial user config overrides across Python, Node.js, and Go (for
  example, setting only `{"mode": "unattended"}` or overriding a single profile threshold).
- CLI subcommands and flags across all three runtimes: `--status` (inspect resolved mode, source,
  and thresholds), `--set-mode <interactive|unattended>` (atomically update user config with
  `0600` permissions while preserving existing keys), and `--help`.

### Fixed

- Fail-closed fallback on malformed hook stdin now respects `unattended` mode configured through
  `~/.gemini/config/autogate.json` or `AUTOGATE_POLICY`, not only `AUTOGATE_MODE`.

## [0.1.0] - 2026-12-09

### Added

- Zero-dependency Go, Node.js, and Python `PreToolUse` hook runtimes backed by the Gemini
  Decisions API (`gemini-decision-1`) with shared [`policy.json`](policy.json) configuration.
- Antigravity plugin bundle (`plugin/`) validated with `agy plugin validate --strict`.
- `interactive` (default) and `unattended` modes with per-mode thresholds, circuit breaker limits,
  and deterministic guard profiles.
- Local fast paths: case/NTFS/symlink-normalized `.env` hard-deny, `read_file` delegation,
  in-workspace edit fast-allow (excluding protected control paths), and bounded POSIX read-only
  shell command/pipeline fast-allow.
- Recoverable file deletion guard tracking agent-created and previously clean git-tracked files,
  plus deterministic destructive `git`/`gh` blocking in `unattended` mode.
- Prompt-injection-resistant JSONL transcript projection with head+tail truncation of the current
  user request.
- Cross-runtime conformance test suite (`tests/conformance.py`), CI matrix across runtime floors
  and operating systems, CodeQL analysis, and attested GitHub Release packaging.
