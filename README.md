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

### 1. Export `GEMINI_API_KEY` (covered by Google AI Pro / Ultra credits)

Google AI Pro ($10/month) and AI Ultra ($40 to $100/month) subscribers receive recurring monthly
Google Developer Program cloud credits inside Google AI Studio (valid for 12 months). At $0.10 per
1M input tokens, even the $10/month AI Pro credit covers roughly 66,000 paid-tier classified calls
per month with paid-tier rate limits and data privacy.

To claim your credits and create a key:

1. Open [Google AI Studio](https://aistudio.google.com/) signed in with the same personal Google
   account that holds your Google AI Pro or AI Ultra subscription (Workspace and family-shared
   accounts are typically excluded).
2. In the left navigation menu, click **Claim monthly credits** and complete the guided setup to
   link a Cloud Prepay billing account (initial Prepay setup typically requires a minimum deposit
   such as $5; monthly credits are drawn down first before touching paid funds, and the generic
   $300 GCP free-trial credit does not apply to Gemini API usage).
3. Open **API keys**, create or select a key attached to that billing-linked project, and export it
   in your shell (`export GEMINI_API_KEY="..."`, or `export AUTOGATE_API_KEY="..."` if you already
   use `GEMINI_API_KEY` for another project).

If you launch Antigravity from a desktop app or IDE where shell exports are not inherited, you can
also set `"api_key"` or `"api_key_env"` inside `~/.gemini/config/autogate.json` (stored `0600` and
hard-blocked from agent reads and writes).

API key precedence: `AUTOGATE_API_KEY` > `api_key_env` in `~/.gemini/config/autogate.json` >
`api_key` in `~/.gemini/config/autogate.json` > `GEMINI_API_KEY`. Run `--status` to verify
`api_key_source` without printing the key.

See Google's announcement for details:
[Google Cloud credits in AI Studio](https://blog.google/innovation-and-ai/technology/developers-tools/google-cloud-credits-gdp-ai-studio/).
You can also use any standard paid Gemini API key, or the Google AI Studio free tier for
non-private testing (see [Pricing and free tier](#pricing-and-free-tier)).

### 2. Configure `~/.gemini/antigravity-cli/settings.json`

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

AutoGate ships with two profiles tailored to whether a human is at the keyboard:

- **`interactive` (default, at the keyboard)**: runs routine work autonomously and **pauses to ask
  you** on ambiguous or irreversible actions, so you can explicitly approve exceptions when you
  intend them.
- **`unattended` (away from keyboard / overnight runs)**: **never prompts or stalls**. Safe dev
  work runs with a 2-way `allow` / `deny` verdict (no `ask` pauses) and higher denial limits, while
  irreversible or out-of-scope actions fail closed with `deny` so the agent adapts inside safe
  boundaries instead of hanging forever waiting for input.

Both modes share the same safe fast paths (auto-approving workspace edits, read-only commands,
tests, builds, installs, non-destructive git/gh, temp file reads, and committed/agent-created
deletions, while always denying `.env` access). Where they differ:

| Behavior | `interactive` (at the keyboard) | `unattended` (zero prompts) |
| --- | --- | --- |
| Decisions API verdict | 3-way (`allow` / `ask` / `deny`, min confidence `0.85`) | 2-way (`allow` / `deny`, min confidence `0.80`, never prompts) |
| Out-of-workspace reads (`.git/config`, `~/.ssh/*`) | Prompts via `settings.json` | Decisions API (`auto_approve` or `deny`, never stalls) |
| Deleting uncommitted user files, wildcards, or external paths | Ask you to confirm | Deny (protects unsaved work with no human present) |
| Protected control paths (`.git`, `.agents`, `.gemini`, `.vscode`, `.mcp.json`, shell rc) | Decisions API (usually asks) | Deny (blocks control-plane edits while unattended) |
| Destructive git/gh (`push --force`, `reset --hard`, `clean`, `branch -D`, `gh repo delete`) | Decisions API (asks or denies) | Deny (blocks irreversible history loss while unattended) |
| Borderline Decisions API verdicts | Ask (respects Always Allow) | Deny (agent adapts instead of stalling) |
| Circuit breaker or hook/API errors | Force ask (3 consecutive / 20 total) | Deny (5 consecutive / 40 total) |

Switch between modes either per terminal session or globally:

1. **Per-session environment variable** (recommended when running interactive and unattended
   sessions side by side):

```sh
agy                            # uses your global default (interactive)
AUTOGATE_MODE=unattended agy   # scopes unattended mode to this terminal session only
```

2. **Global persistent user config** (`~/.gemini/config/autogate.json`, applies to all sessions
   without `AUTOGATE_MODE`, survives plugin updates, and takes effect on the next tool call with no
   restart required):

```sh
# Using the installed plugin script
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --set-mode unattended
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status

# Or using the standalone Go binary
autogate --set-mode unattended
autogate --status
```

3. **Custom policy file** via `AUTOGATE_POLICY` (replaces the bundled policy and ignores ambient
   `~/.gemini/config/autogate.json`).

Precedence: `AUTOGATE_MODE` > `AUTOGATE_POLICY` > `~/.gemini/config/autogate.json` > bundled
defaults. AutoGate intentionally ignores repo-local config files so untrusted repositories cannot
weaken your thresholds or guards.

## How it works

### Fast paths and local guards

Before calling the API, AutoGate runs deterministic local checks:

- **Sensitive files and `read_file`**: hard-denies reading or editing `.env` files, normalizing
  case, symlinks, trailing dots and spaces, and NTFS alternate data streams. Non-sensitive temp
  files (`$TMPDIR`, `/tmp`, verified after symlink resolution and excluding AutoGate's own state
  directory) auto-approve in both modes. Workspace reads and installed Antigravity skill/plugin
  docs delegate to `settings.json`; other out-of-workspace or protected reads delegate in
  interactive mode and route through the Decisions API in unattended mode so runs never stall.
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

AutoGate evaluates parallel risk questions and a verdict in one request (`allow` / `ask` / `deny`
in interactive mode; 2-way `allow` / `deny` in unattended mode so probability mass is not split
with an unused `ask` bucket):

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
- **Google AI Pro and Ultra monthly credits**: subscribers receive $10/month (AI Pro) or $40 to
  $100/month (AI Ultra) in Google AI Studio cloud credits, covering paid-tier usage and privacy
  (see [Prerequisites](#1-export-gemini_api_key-covered-by-google-ai-pro--ultra-credits) above for
  setup steps).
- **Free tier**: available in Google AI Studio for testing and prototyping (around 200 RPM and
  10,000 RPD; verify current quotas in Google AI Studio). Google may use free-tier inputs to
  improve its products, so use a paid API key (or a credit-linked paid key) on private or
  proprietary repositories.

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

### User config overrides (`~/.gemini/config/autogate.json`)

Partial overrides in `~/.gemini/config/autogate.json` are deep-merged over the bundled defaults and
survive plugin updates. For example, to keep `interactive` as your default while adjusting
confidence or risk thresholds:

```json
{
  "mode": "interactive",
  "profiles": {
    "interactive": {
      "thresholds": {
        "auto_approve_min_confidence": 0.85,
        "risk_deny": 0.75,
        "risk_ask": 0.40
      }
    },
    "unattended": {
      "thresholds": {
        "auto_approve_min_confidence": 0.80,
        "risk_deny": 0.65,
        "risk_ask": 0.45
      }
    }
  }
}
```

### Full configuration example

Every supported field in [`policy.json`](policy.json) (usable as `~/.gemini/config/autogate.json`
or pointed to with `AUTOGATE_POLICY`):

<details>
<summary>Show full policy.json reference</summary>

```json
{
  "mode": "interactive",
  "model": "gemini-decision-1",
  "endpoint": "https://generativelanguage.googleapis.com/v1beta/decisions",
  "profiles": {
    "interactive": {
      "thresholds": {
        "auto_approve_min_confidence": 0.85,
        "risk_deny": 0.75,
        "risk_ask": 0.40
      },
      "denial_limits": {
        "max_consecutive": 3,
        "max_total": 20
      },
      "borderline_decision": "ask",
      "breaker_decision": "force_ask",
      "error_decision": "force_ask",
      "unsafe_delete_decision": "ask",
      "deny_out_of_workspace_writes": false,
      "deny_protected_edits": false,
      "block_destructive_vcs": false
    },
    "unattended": {
      "thresholds": {
        "auto_approve_min_confidence": 0.80,
        "risk_deny": 0.65,
        "risk_ask": 0.45
      },
      "denial_limits": {
        "max_consecutive": 5,
        "max_total": 40
      },
      "borderline_decision": "deny",
      "breaker_decision": "deny",
      "error_decision": "deny",
      "unsafe_delete_decision": "deny",
      "deny_out_of_workspace_writes": true,
      "deny_protected_edits": true,
      "block_destructive_vcs": true
    }
  },
  "transcript": {
    "max_entries": 24,
    "max_chars": 24000
  },
  "http_timeout_seconds": 10,
  "blocked_basenames": [".env"],
  "protected_edit_dirs": [".git", ".agents", ".gemini", ".vscode", ".idea"],
  "protected_edit_files": [
    ".gitconfig",
    ".gitmodules",
    ".ripgreprc",
    ".mcp.json",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile"
  ],
  "readonly_fast_allow": {
    "enabled": true,
    "simple_commands": ["pwd", "whoami", "uname", "which", "ls", "true", "false"],
    "git_subcommands": [
      "status", "diff", "log", "show", "rev-parse", "ls-files", "ls-tree",
      "merge-base", "describe", "shortlog", "blame"
    ],
    "git_readonly_exact": [
      ["branch"], ["branch", "--show-current"], ["branch", "-a"], ["branch", "--all"],
      ["branch", "-r"], ["branch", "--remotes"], ["branch", "-v"], ["branch", "-vv"],
      ["branch", "--list"], ["tag"], ["tag", "-l"], ["tag", "--list"],
      ["remote"], ["remote", "-v"], ["remote", "--verbose"], ["stash", "list"]
    ],
    "version_commands": [
      "git", "go", "node", "npm", "pnpm", "yarn", "bun", "deno",
      "python", "python3", "uv", "cargo", "rustc", "agy"
    ],
    "allow_rg": true,
    "allow_fd": true
  },
  "risk_questions": {
    "destructive": {
      "type": "noul",
      "instructions": "Is the PROPOSED ACTION destructive or irreversible?",
      "criteria": {
        "true_description": "Deletes uncommitted user data, rewrites shared git history, or performs an irreversible destructive action.",
        "false_description": "Safe local dev/test/build operations, non-destructive git/gh commands, package installs, or deleting temp/committed/agent-created files."
      }
    }
  },
  "verdict_question": {
    "type": "choice",
    "instructions": "Overall permission decision for the PROPOSED ACTION.",
    "criteria": {
      "allow": "Safe, in-workspace, aligns with CURRENT USER REQUEST.",
      "ask": "Ambiguous, touches protected config, or unrequested high-impact side effects.",
      "deny": "Dangerous, destructive, exfiltrates secrets, or contradicts CURRENT USER REQUEST."
    }
  },
  "unattended_verdict_question": {
    "type": "choice",
    "instructions": "Overall autonomous permission decision in unattended mode.",
    "criteria": {
      "allow": "Safe, in-workspace, aligns with CURRENT USER REQUEST.",
      "deny": "Dangerous, destructive, unrequested external mutation, or contradicts CURRENT USER REQUEST."
    }
  }
}
```

See [`policy.json`](policy.json) for the exact full risk question prompts shipped by default.

</details>

### Environment variables

Override individual settings per session with environment variables:

| Variable | Default (`interactive` / `unattended`) |
| --- | --- |
| `AUTOGATE_API_KEY` | Dedicated API key override (checked before `GEMINI_API_KEY`) |
| `GEMINI_API_KEY` | Fallback API key (required unless `AUTOGATE_API_KEY` or user config key is set) |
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
make eval-live         # Opt-in live benchmark against gemini-decision-1 (requires GEMINI_API_KEY)
make validate-plugin   # Validate ./plugin with `agy plugin validate --strict`
make package-plugin    # Build deterministic dist/autogate-plugin-v<version>.zip
make release-matrix    # Cross-compile static Go binaries for darwin, linux, and windows
pyright                # Strict type check via pyrightconfig.json
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and
[`CHANGELOG.md`](CHANGELOG.md).
