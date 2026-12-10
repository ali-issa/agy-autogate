# agy-autogate

A `PreToolUse` permission classifier for Antigravity (`agy`), backed by the Gemini Decisions API
(`gemini-decision-1`).

AutoGate keeps safe local work autonomous while blocking secrets, unrecoverable deletions, and
risky shell commands. Routine file edits and read-only commands are decided locally in milliseconds
with zero API calls. Everything else is evaluated by `gemini-decision-1` in a single forward pass
with parallel risk scores and no generated text tokens.

> **Early release:** AutoGate is in early development (`0.x`) and is provided as-is. Model-based
> classification is probabilistic, and deterministic guards cannot anticipate every shell or
> filesystem edge case. Test AutoGate thoroughly in a non-critical repository first, begin in
> `interactive` mode, maintain clean version control history, and consider layering it with
> Antigravity's OS terminal sandbox (`agentMode: "auto"`) before using it on important or
> unattended work.

## Prerequisites

1. Export `GEMINI_API_KEY` in your shell environment.
2. Configure `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

- **`toolPermission`**: use `request-review` or `proceed-in-sandbox`. Avoid `strict`, which
  overrides hook auto-approvals and prompts on every tool call, and avoid `always-proceed`, which
  fails open on unmatched tools.
- **`agentMode`**: use `accept-edits` (or the default) so AutoGate acts as the command gate, or use
  `auto` to layer AutoGate on top of Antigravity's OS terminal sandbox.

## Modes

Switch between `interactive` (default) and `unattended` in any of three ways. Changes to the user
config file take effect on the next tool call with no restart required:

1. **Persistent user config** (`~/.gemini/config/autogate.json`, survives plugin updates and works
   in both CLI and Antigravity App/IDE):

```sh
# Using the installed plugin script
node ~/.gemini/config/plugins/autogate/scripts/autogate.mjs --set-mode unattended
node ~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status

# Or using the standalone Go binary
autogate --set-mode unattended
autogate --status
```

You can also edit `~/.gemini/config/autogate.json` directly:

```json
{
  "mode": "unattended"
}
```

2. **Per-session environment variable**:

```sh
agy                            # interactive mode (default)
AUTOGATE_MODE=unattended agy   # unattended mode (for overnight /goal runs)
```

3. **Custom policy file** via `AUTOGATE_POLICY` (sets `mode` alongside full policy overrides).

Precedence: `AUTOGATE_MODE` > `AUTOGATE_POLICY` > `~/.gemini/config/autogate.json` > bundled
defaults. AutoGate intentionally ignores repo-local config files so untrusted repositories cannot
weaken your thresholds or guards.

| Action | `interactive` (default) | `unattended` |
| --- | --- | --- |
| Workspace edits, read-only commands, tests, builds, installs, non-destructive git/gh | Auto-approve | Auto-approve |
| Reading `.env` (including symlinks and case variants) | Deny | Deny |
| Reading other files | Delegate to `settings.json` | Delegate to `settings.json` |
| Deleting cleanly committed, agent-created, or temp files | Allowed | Allowed |
| Deleting uncommitted user files, untracked files, wildcards, or external paths | Ask | Deny |
| Protected control paths (`.git`, `.agents`, `.gemini`, `.vscode`, `.mcp.json`, shell rc) | Decisions API | Deny |
| Destructive git/gh (`push --force`, `reset --hard`, `clean`, `branch -D`, `gh repo delete`) | Decisions API | Deny |
| Borderline Decisions API verdicts | Ask (respects Always Allow) | Deny |
| Circuit breaker or hook/API errors | Force ask (3 consecutive / 20 total) | Deny (5 consecutive / 40 total) |

## How it works

### Fast paths and local guards

Before calling the API, AutoGate runs deterministic local checks:

- **Sensitive files**: hard-denies reading or editing `.env` files, normalizing case, symlinks,
  trailing dots and spaces, and NTFS alternate data streams. Other `read_file` calls are delegated
  to your `settings.json` rules.
- **Circuit breaker**: checked before any auto-approval path so a tripped session cannot silently
  resume.
- **Workspace edits**: auto-approves writes inside active workspace roots while excluding protected
  config directories and files. Newly created files and previously clean git-tracked files are
  recorded in conversation state.
- **Read-only commands**: auto-approves strictly read-only shell commands and pipelines (such as
  `git status`, `git diff --stat | wc -l`, `rg`, `fd`, `ls`, and version checks) using a bounded
  POSIX tokenizer.
- **Safe deletion guard**: inspects `rm`, `unlink`, and `rmdir` targets across compound shell
  chains. Deletions of temp files, agent-created files, cleanly committed files, and clean files
  later modified by the agent may proceed. Uncommitted user edits, untracked files, wildcards, and
  paths outside the workspace are gated (`ask` in interactive mode, `deny` in unattended mode).
- **Unattended VCS guard**: in unattended mode, deterministically blocks destructive git and `gh`
  operations and out-of-workspace writes while allowing package installs and normal git/PR flows.

### Transcript projection

When a tool call needs model evaluation, AutoGate reads `transcript.jsonl` and serializes user
prompts and past tool calls as JSONL lines. The active prompt from `lastUserInput` is framed
separately under `CURRENT USER REQUEST` with head-and-tail truncation. Tool outputs and assistant
prose are excluded to resist indirect prompt injection and turn spoofing.

### Decisions API gating

AutoGate evaluates parallel risk questions and a three-way verdict in one request:

- Any risk score at or above `risk_deny`, or a `deny` verdict, returns `deny` (or trips the circuit
  breaker).
- Any risk score at or above `risk_ask`, a non-`allow` verdict, or confidence below
  `auto_approve_min_confidence` returns the mode's borderline decision (`ask` or `deny`).
- Otherwise AutoGate returns `auto_approve` and resets the consecutive denial counter.

### Fail-closed behavior

Missing API keys, malformed stdin, network or HTTP failures, and missing risk scores always return
the mode's error decision (`force_ask` in interactive mode, `deny` in unattended mode) with exit
code `0`.

## Implementations

All three implementations share [`policy.json`](policy.json) with embedded defaults, have zero
third-party dependencies, and pass the same cross-runtime conformance suite in
[`tests/conformance.py`](tests/conformance.py).

| Implementation | Path | Runtime | Notes |
| --- | --- | --- | --- |
| Node.js | [`node/autogate.mjs`](node/autogate.mjs) | Node 18+ | Single-file script; bundled in [`plugin/`](plugin/) |
| Python | [`python/autogate.py`](python/autogate.py) | Python 3.10+ | Reference implementation for reading and prototyping |
| Go | [`go/`](go/) | Go 1.22+ | Standalone static binary with lowest startup latency |

## Latency, token usage, and cost

Most tool calls never hit the network. File reads, workspace edits, blocked paths, and read-only
shell commands resolve locally with zero token usage.

### Local fast-path latency

Median of 15 runs of `git status` on Apple Silicon macOS (0 API calls, 0 tokens):

| Implementation | Median | Min | Max |
| --- | --- | --- | --- |
| Go (`bin/autogate`) | 4.3 ms | 4.2 ms | 22.5 ms |
| Node.js (`node/autogate.mjs`) | 33.0 ms | 31.9 ms | 37.2 ms |
| Python (`python/autogate.py`) | 69.7 ms | 68.3 ms | 72.4 ms |

### Live `gemini-decision-1` usage

End-to-end calls against `POST /v1beta/decisions` using the default 6-question policy on
`pnpm test`:

| Session context | Input tokens | Output tokens | Latency |
| --- | --- | --- | --- |
| Short (1 turn) | 1,401 | 0 | 297 ms |
| Medium (6 turns) | 1,746 | 0 | 276 ms |
| Long (12 turns / 24 entries, capped) | 2,167 | 0 | 229 ms |

Because transcript projection strips tool outputs and assistant prose and caps history at 24
entries, classified calls stay bounded around 1,300 to 2,200 input tokens regardless of total
session length.

### Pricing and free tier

- **Paid tier**: $0.10 per 1M input tokens and $0 output tokens (no text generation). A typical
  1,500-token call costs about $0.00015 (roughly 6,600 classified calls per $1). Expect roughly
  $0.008 to $0.015 per interactive workday (50 to 100 classified calls after fast paths), or about
  $0.075 for a 500-call unattended run.
- **Free tier**: available in Google AI Studio for testing and prototyping (around 200 RPM and
  10,000 RPD; verify current quotas in Google AI Studio). Google may use free-tier inputs to
  improve its products, so use a paid API key on private or proprietary repositories.

## Installation

### Antigravity plugin

```sh
git clone https://github.com/ali-issa/agy-autogate.git
agy plugin validate --strict ./agy-autogate/plugin
agy plugin install ./agy-autogate/plugin
```

You can also download `autogate-plugin-v*.zip` from
[GitHub Releases](https://github.com/ali-issa/agy-autogate/releases), verify its checksum and
provenance attestation (see [`SECURITY.md`](SECURITY.md)), extract it, and run
`agy plugin install ./autogate`.

To scope the plugin to a single repository instead of installing globally, copy `plugin/` into
`.agents/plugins/autogate/`.

### Node.js standalone hook

```sh
cp node/autogate.mjs ~/.gemini/config/autogate.mjs
chmod +x ~/.gemini/config/autogate.mjs
```

Merge [`node/hooks.json`](node/hooks.json) into `~/.gemini/config/hooks.json`.

### Python standalone hook

```sh
cp python/autogate.py ~/.gemini/config/autogate.py
chmod +x ~/.gemini/config/autogate.py
```

Merge [`python/hooks.json`](python/hooks.json) into `~/.gemini/config/hooks.json`.

### Go standalone binary

Download a prebuilt static binary from
[GitHub Releases](https://github.com/ali-issa/agy-autogate/releases), or build locally:

```sh
make build-go
cp bin/autogate /usr/local/bin/autogate
```

Merge [`go/hooks.json`](go/hooks.json) into `~/.gemini/config/hooks.json`.

Run `/hooks` inside `agy` to confirm the hook is active.

## Configuration

Set `AUTOGATE_POLICY` to a custom JSON file matching [`policy.json`](policy.json), or override
individual settings with environment variables:

| Variable | Default (`interactive` / `unattended`) |
| --- | --- |
| `GEMINI_API_KEY` | Required |
| `AUTOGATE_MODE` | `interactive` (`interactive` or `unattended`) |
| `AUTOGATE_USER_CONFIG` | `~/.gemini/config/autogate.json` |
| `AUTOGATE_POLICY` | Embedded or sibling config |
| `AUTOGATE_MODEL` | `gemini-decision-1` |
| `AUTOGATE_ENDPOINT` | `https://generativelanguage.googleapis.com/v1beta/decisions` |
| `AUTOGATE_MIN_CONFIDENCE` | `0.85` / `0.80` |
| `AUTOGATE_DENY_THRESHOLD` | `0.75` / `0.65` |
| `AUTOGATE_ASK_THRESHOLD` | `0.40` / `0.45` |
| `AUTOGATE_MAX_CONSECUTIVE_DENIALS` | `3` / `5` |
| `AUTOGATE_MAX_TOTAL_DENIALS` | `20` / `40` |
| `AUTOGATE_READONLY_FAST_ALLOW` | `true` |
| `AUTOGATE_TIMEOUT_SECONDS` | `10` |
| `AUTOGATE_STATE_DIR` | Per-user temp directory |

## Development

```sh
make check             # Bundle sync, gofmt, go vet, Go race tests, Node/Python syntax, conformance suite
make validate-plugin   # Validate ./plugin with `agy plugin validate --strict`
make package-plugin    # Build deterministic dist/autogate-plugin-v<version>.zip
make release-matrix    # Cross-compile static Go binaries for darwin, linux, and windows
pyright                # Strict type check via pyrightconfig.json
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and
[`CHANGELOG.md`](CHANGELOG.md).
