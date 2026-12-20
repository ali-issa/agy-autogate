# agy-autogate

A `PreToolUse` permission classifier for Antigravity (`agy`), powered by the Gemini Decisions API
(`gemini-decision-2`).

AutoGate lets safe development work run autonomously without prompts, hard-denies unrequested risks
so long tasks never stall, and prompts (`force_ask`) only when you explicitly ask for a guarded
action. Routine edits and read-only commands resolve locally in ~40 ms with zero API calls.

> **Early release:** AutoGate (`0.x`) is experimental. Test in a non-critical repo first, keep clean
> git history, and consider layering Antigravity's OS sandbox (`agentMode: "auto"`).

## Quick start

### 1. Get a Gemini API key

- **Google AI Pro / AI Ultra subscribers**: open [Google AI Studio](https://aistudio.google.com/)
  with your subscriber account, click **Claim monthly credits** in the left menu to link a billing
  project, and create an API key on that project
  ([details](https://blog.google/innovation-and-ai/technology/developers-tools/google-cloud-credits-gdp-ai-studio/)).
- **Standard Gemini API key**: any paid key works. Avoid the free tier on private repos (Google may
  use free-tier inputs to improve its products).

Export your key:

```sh
export GEMINI_API_KEY="your-key"
# Or use a dedicated variable if GEMINI_API_KEY is already taken:
export AUTOGATE_API_KEY="your-key"
```

For the Antigravity desktop app (which may not inherit shell env vars), store `"api_key"` in
`~/.gemini/config/autogate.json` instead.

### 2. Configure Antigravity (`~/.gemini/antigravity-cli/settings.json`)

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

- Use `request-review` (or `proceed-in-sandbox`). Do not use `strict` (blocks hook auto-approvals)
  or `always-proceed` (fails open).
- Use `agentMode: "accept-edits"` for AutoGate as the command gate, or `"auto"` to add Antigravity's
  OS terminal sandbox underneath.

### 3. Install the plugin (Node.js 18+)

```sh
agy plugin install https://github.com/ali-issa/agy-autogate/tree/main/plugin
```

Verify installation inside `agy` with `/hooks`, or from your terminal:

```sh
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status
# Clear tripped circuit breaker counters (preserves tracked agent-created files):
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --reset
```

You can also install from a release archive (`autogate-plugin-v*.zip` on
[GitHub Releases](https://github.com/ali-issa/agy-autogate/releases)), or copy `plugin/` into
`.agents/plugins/autogate/` for a single repo.

## How it behaves

No modes to switch. AutoGate checks deterministic local rules first, then evaluates everything else
in a single `gemini-decision-2` forward pass (`0` output tokens).

- **Auto-approve**: workspace edits, read-only shell commands/pipelines (`git status`, `rg`, `fd`,
  `ls`, etc.), temp file reads, current-conversation truncated tool outputs, pure deletions of
  agent-created or temp files, tests, builds, package installs, non-destructive `git`/`gh` commands,
  and deleting cleanly committed files or gitignored build artifacts.
- **Prompt (`force_ask`)**: guarded actions you explicitly ask for in your prompt (editing or
  reading `.env`, editing `.git/config` or `.agents/...`, writing outside the workspace, deleting an
  uncommitted file, `git push --force`, `git reset --hard`, `npm publish`, `kubectl apply`), or when
  the per-turn circuit breaker trips (clears automatically when you approve a prompt or send a new
  message, or via `--reset`).
- **Hard deny**: unrequested or broad-task guarded actions, symlinks/path tricks targeting `.env`,
  any read or edit of `~/.gemini/config/autogate.json`, prompt injection, `curl | sh`, shell secret
  exfiltration, and guarded actions when the classifier API is unreachable.

## Performance and cost

- **Local fast paths**: ~40 ms, `0` tokens (covers most calls).
- **Live benchmark** (`pnpm run eval:live`, 43 cases in
  [`benchmarks/cases.json`](benchmarks/cases.json)): **43/43 passed**, `284 ms` median latency on
  `gemini-decision-2` (down from `438 ms` on `gemini-decision-1`).
- **Token footprint**: `1,300 to 2,300` input tokens and `0` output tokens per classified call.

## Configuration

Optional partial overrides live in `~/.gemini/config/autogate.json` (deep-merged over
[`plugin/scripts/autogate.json`](plugin/scripts/autogate.json) and preserved across updates):

```json
{
  "api_key_env": "MY_AUTOGATE_GEMINI_KEY",
  "thresholds": {
    "auto_approve_min_confidence": 0.65,
    "risk_deny": 0.65,
    "risk_ask": 0.45,
    "explicit_request_min_confidence": 0.8
  },
  "denial_limits": {
    "max_consecutive": 5,
    "max_total": 40
  }
}
```

API key lookup order: `AUTOGATE_API_KEY` > `api_key_env` in user config > `api_key` in user config >
`GEMINI_API_KEY`. Repo-local config files are ignored, and `api_key` / `api_key_env` are ignored in
`AUTOGATE_POLICY`.

<details>
<summary>Environment variables</summary>

| Variable                           | Purpose                                                       |
| ---------------------------------- | ------------------------------------------------------------- |
| `AUTOGATE_API_KEY`                 | Dedicated Gemini API key (highest precedence)                 |
| `GEMINI_API_KEY`                   | Fallback Gemini API key                                       |
| `AUTOGATE_USER_CONFIG`             | Override path to `~/.gemini/config/autogate.json`             |
| `AUTOGATE_POLICY`                  | Override path to a custom policy JSON file                    |
| `AUTOGATE_MODEL`                   | Override model (default `gemini-decision-2`)                  |
| `AUTOGATE_ENDPOINT`                | Override Decisions API endpoint                               |
| `AUTOGATE_MIN_CONFIDENCE`          | Minimum `allow` confidence to auto-approve (`0.50` to `1.0`)  |
| `AUTOGATE_DENY_THRESHOLD`          | Risk threshold for `deny` (`0.0` to `1.0`)                    |
| `AUTOGATE_ASK_THRESHOLD`           | Risk threshold for review/veto (`0.0` to `1.0`)               |
| `AUTOGATE_EXPLICIT_CONFIDENCE`     | Minimum `explicit_user_request` confidence (`0.50` to `1.0`)  |
| `AUTOGATE_MAX_CONSECUTIVE_DENIALS` | Consecutive denials before circuit breaker trips (`1` to 100) |
| `AUTOGATE_MAX_TOTAL_DENIALS`       | Total denials before circuit breaker trips (`1` to 1000)      |
| `AUTOGATE_READONLY_FAST_ALLOW`     | Toggle local read-only fast-allow (`true`/`false`)            |
| `AUTOGATE_TIMEOUT_SECONDS`         | Decisions API HTTP timeout (`1` to `60`)                      |
| `AUTOGATE_STATE_DIR`               | Override directory for per-conversation state files           |

</details>

## Development

Authored in strict TypeScript (`src/`) and bundled into a single zero-dependency Node 18+ script at
[`plugin/scripts/autogate.mjs`](plugin/scripts/autogate.mjs).

```sh
pnpm install
pnpm run build            # Bundle src/ -> plugin/scripts/autogate.mjs
pnpm run check            # Bundle sync, knip, oxfmt, oxlint --deny-warnings, tsc --noEmit
pnpm run test:coverage    # Vitest unit + E2E tests (>= 90% coverage)
pnpm run validate:plugin  # agy plugin validate --strict ./plugin
pnpm run eval:live        # Opt-in 43-case live benchmark (requires API key)
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and [`LICENSE`](LICENSE)
(MIT).
