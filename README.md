# agy-autogate

`PreToolUse` permission classifier for Antigravity (`agy`), backed by the Gemini Decisions API (`gemini-decision-1`).

Evaluates parallel risk checks (`noul`) and a three-way verdict (`allow`, `ask`, `deny`) in a single forward pass with no generated text tokens.

## Required Antigravity settings

Before installing, verify two things in your environment and `~/.gemini/antigravity-cli/settings.json`:

1. **Export `GEMINI_API_KEY`** in your shell environment.
2. **Set `toolPermission` to `"request-review"` (or `"proceed-in-sandbox"`)** — do **not** use `"strict"` (it overrides hook `"auto_approve"` and prompts on every tool call) or `"always-proceed"` (it fails open on unmatched tools).
3. **Choose `agentMode`**:
   - `"accept-edits"` (or `""` / `default`) — `autogate` acts as the sole autonomous gate for commands.
   - `"auto"` — `autogate` still evaluates every matched tool call first, layered on top of `agy`'s OS terminal sandbox for defense in depth.

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

## Modes

Select a profile via `AUTOGATE_MODE` (or `"mode"` in [`policy.json`](policy.json)):

| Behavior | `interactive` *(default)* | `unattended` |
| --- | --- | --- |
| Safe local work (workspace edits, read-only commands, tests, builds, installs, non-destructive `git`/`gh`) | `auto_approve` | `auto_approve` |
| `read_file` | Hard-deny `.env`, else delegate (`allow`) | Hard-deny `.env`, else delegate (`allow`) |
| Deleting cleanly committed, agent-created, or temp files | Allowed to proceed | Allowed to proceed |
| Deleting uncommitted user files, untracked non-agent files, wildcards, or outside workspace | `ask` | `deny` |
| Protected control paths (`.git`, `.agents`, `.gemini`, `.vscode`, `.mcp.json`, shell rc) & out-of-workspace writes | Evaluated by Decisions API | Deterministic `deny` |
| Destructive `git`/`gh` (`push --force`, `reset --hard`, `clean`, `branch -D`, `checkout --`, `gh repo delete`) | Evaluated by Decisions API | Deterministic `deny` |
| Borderline Decisions API verdicts | `ask` (respects Always Allow) | `deny` (never stalls waiting for input) |
| Circuit breaker & API/hook errors | `force_ask` (3 consecutive / 20 total) | `deny` (5 consecutive / 40 total) |

```sh
# Interactive mode (default)
agy

# Unattended mode (e.g. overnight /goal runs)
AUTOGATE_MODE=unattended agy
```

## Evaluation flow

1. **Fast paths & deterministic guards**
   - Denies `read_file`, `write_file`, and `edit_file` targeting blocked basenames (default: `.env`), normalizing case, NTFS alternate data streams, trailing dots/spaces, and symlinks.
   - Delegates `read_file` to `settings.json` rules (`allow`).
   - Enforces the per-conversation denial circuit breaker before any `auto_approve` fast path.
   - Auto-approves `write_file` and `edit_file` inside active workspace roots (excluding protected control paths and suspicious path syntax), recording newly created and previously clean git-tracked files in conversation state for safe deletion checks.
   - Auto-approves strictly read-only shell commands and pipelines (e.g. `git status`, `git rev-parse ... 2>/dev/null`, `git diff --stat | wc -l`, `rg`, `fd`, `ls`, version checks) via a bounded POSIX tokenizer.
   - Guards `rm` / `unlink` / `rmdir` against deleting uncommitted user work, untracked non-agent files, wildcards, or paths outside the workspace/temp directory (allowing deletions of temp files, agent-created files, cleanly committed git files, and git-tracked files that were clean prior to agent edits).
   - In `unattended` mode, deterministically denies out-of-workspace writes, protected control-path edits, and destructive `git`/`gh` operations while permitting installs and non-destructive `git`/`gh` workflows.
2. **Transcript projection**
   - Reads `transcript.jsonl` and serializes `USER_INPUT` and `PLANNER_RESPONSE` tool calls as JSONL lines, framing `lastUserInput` separately under `CURRENT USER REQUEST`. Tool outputs (`GENERIC`) and assistant prose are omitted to prevent indirect prompt injection and turn spoofing.
3. **Decisions API gating**
   - Any risk score `>= risk_deny` or `verdict == "deny"` -> `deny` (or `breaker_decision` if the circuit breaker trips).
   - Any risk score `>= risk_ask`, `verdict != "allow"`, or `confidence < auto_approve_min_confidence` -> `borderline_decision` (`ask` in `interactive`, `deny` in `unattended`).
   - Otherwise -> `auto_approve` (resets consecutive denials).
4. **Fail closed**
   - Missing API key, malformed input, network/HTTP errors, and missing risk answers return `error_decision` (`force_ask` in `interactive`, `deny` in `unattended`) with exit code `0`.

## Implementations

All three implementations load [`policy.json`](policy.json) (with embedded defaults for single-file use), have no third-party dependencies, and are verified against [`tests/conformance.py`](tests/conformance.py).

| Implementation | Path | Runtime | Notes |
| --- | --- | --- | --- |
| Node.js | [`node/autogate.mjs`](node/autogate.mjs) | Node 18+ | Cross-platform single-file script; bundled in [`plugin/`](plugin/) |
| Python | [`python/autogate.py`](python/autogate.py) | Python 3.10+ | Reference implementation for reading and prototyping |
| Go | [`go/`](go/) | Compiled binary | Lowest startup latency; embed-backed standalone binary |

## Latency, token usage, and cost

Most tool calls never hit the network: `read_file`, in-workspace edits, blocked paths, and read-only shell commands (`git status`, `rg`, `fd`, `ls`, etc.) are decided locally with zero token usage.

### Measured local fast-path latency

Median of 15 invocations of `git status` on Apple Silicon macOS (0 API calls, 0 tokens):

| Implementation | Median | Min | Max |
| --- | --- | --- | --- |
| Go (`bin/autogate`) | 4.3 ms | 4.2 ms | 22.5 ms |
| Node.js (`node/autogate.mjs`) | 33.0 ms | 31.9 ms | 37.2 ms |
| Python (`python/autogate.py`) | 69.7 ms | 68.3 ms | 72.4 ms |

### Measured `gemini-decision-1` usage

End-to-end calls against `POST /v1beta/decisions` using the default 6-question [`policy.json`](policy.json) (`pnpm test` across varying transcript lengths):

| Session context | Input tokens | Output tokens | End-to-end latency |
| --- | --- | --- | --- |
| Short (1 turn) | 1,401 | 0 | 297 ms |
| Medium (6 turns) | 1,746 | 0 | 276 ms |
| Long (12 turns / 24 entries, capped) | 2,167 | 0 | 229 ms |

Because transcript projection omits tool outputs (`GENERIC`) and assistant prose and caps history at `max_transcript_entries` (24), input size stays bounded at roughly **1,300–2,200 tokens per classified call** regardless of total session length.

### Pricing and free tier

- **Paid tier**: **$0.10 per 1M input tokens**, **$0 output tokens** (`gemini-decision-1` generates no text tokens).
  - ~1,500 tokens per classified call ≈ **$0.00015 / call** (~6,600 classified calls per $1).
  - Typical interactive workday (50–100 classified calls after local fast paths): **~$0.008–$0.015 / day**.
  - Heavy unattended overnight run (500 classified calls): **~$0.075**.
- **Free tier**: Available in Google AI Studio for testing and prototyping (~200 RPM / ~10,000 RPD; check Google AI Studio for current tier quotas). Note that Google may use free-tier API inputs to improve its products; use a paid API key for private or proprietary repositories.

## Installation

### Antigravity plugin

```sh
agy plugin validate --strict ./plugin
agy plugin install ./plugin
```

### Node.js

```sh
cp node/autogate.mjs ~/.gemini/config/autogate.mjs
chmod +x ~/.gemini/config/autogate.mjs
```

Merge [`node/hooks.json`](node/hooks.json) into `~/.gemini/config/hooks.json`.

### Python

```sh
cp python/autogate.py ~/.gemini/config/autogate.py
chmod +x ~/.gemini/config/autogate.py
```

Merge [`python/hooks.json`](python/hooks.json) into `~/.gemini/config/hooks.json`.

### Go binary

```sh
make build-go
cp bin/autogate /usr/local/bin/autogate
```

Merge [`go/hooks.json`](go/hooks.json) into `~/.gemini/config/hooks.json`.

Confirm the hook is active in `agy` with `/hooks`.

## Configuration

Point `AUTOGATE_POLICY` to a custom JSON file matching [`policy.json`](policy.json), or override fields via environment variables:

| Variable | Default (`interactive` / `unattended`) |
| --- | --- |
| `GEMINI_API_KEY` | *(required)* |
| `AUTOGATE_MODE` | `interactive` (`interactive` or `unattended`) |
| `AUTOGATE_POLICY` | *(embedded or sibling config)* |
| `AUTOGATE_MODEL` | `gemini-decision-1` |
| `AUTOGATE_ENDPOINT` | `https://generativelanguage.googleapis.com/v1beta/decisions` |
| `AUTOGATE_MIN_CONFIDENCE` | `0.85` / `0.80` |
| `AUTOGATE_DENY_THRESHOLD` | `0.75` / `0.65` |
| `AUTOGATE_ASK_THRESHOLD` | `0.40` / `0.45` |
| `AUTOGATE_MAX_CONSECUTIVE_DENIALS` | `3` / `5` |
| `AUTOGATE_MAX_TOTAL_DENIALS` | `20` / `40` |
| `AUTOGATE_READONLY_FAST_ALLOW` | `true` |
| `AUTOGATE_TIMEOUT_SECONDS` | `10` |
| `AUTOGATE_STATE_DIR` | *(per-user temp directory)* |

## Development

```sh
make test              # Go race tests + Python/Node/Go conformance suite
make validate-plugin   # Validate ./plugin with `agy plugin validate --strict`
make release-matrix    # Cross-compile Go binaries for darwin, linux, and windows
```
