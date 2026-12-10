# AutoGate

A `PreToolUse` permission classifier hook backed by the Gemini Decisions API (`gemini-decision-1`).

Routine workspace edits and read-only commands are approved locally in milliseconds. Other shell
commands and sensitive operations are classified in a single forward pass without generating text
tokens.

> **Early release:** AutoGate is in early development (`0.x`). Model-based permission decisions are
> probabilistic and local guards cannot anticipate every edge case. Test AutoGate in a non-critical
> repository first, start in `interactive` mode, keep clean version control backups, and use it
> responsibly before relying on it for important or unattended work.

## Prerequisites

1. Node.js 18+ and `GEMINI_API_KEY` exported in your shell environment.
2. Configure `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

- Set `toolPermission` to `request-review` or `proceed-in-sandbox`. Do not use `strict` (it
  overrides hook auto-approvals) or `always-proceed` (it fails open on unmatched tools).
- Use `agentMode` set to `accept-edits` for AutoGate as the command gate, or `auto` to layer
  AutoGate over Antigravity's OS terminal sandbox.

## Modes

- **Interactive** (`interactive`, default): minimal prompts; borderline actions return `ask` and
  respect Always Allow.
- **Unattended** (`unattended`): designed for overnight autonomous runs. Never stalls on prompts;
  deterministically denies out-of-workspace writes, protected config edits, destructive git/gh
  commands, and unrecoverable deletions while allowing installs and non-destructive git/gh
  workflows.

Switch modes permanently in `~/.gemini/config/autogate.json` (takes effect on the next tool call
and survives plugin updates), or per session with `AUTOGATE_MODE=unattended`:

```sh
node ~/.gemini/config/plugins/autogate/scripts/autogate.mjs --set-mode unattended
node ~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status
```

## Configuration

Put partial overrides (such as `{"mode": "unattended"}`) in `~/.gemini/config/autogate.json`, set
`AUTOGATE_POLICY` to replace the bundled policy file, or tune thresholds with
`AUTOGATE_MIN_CONFIDENCE`, `AUTOGATE_DENY_THRESHOLD`, and `AUTOGATE_ASK_THRESHOLD`.

Precedence: `AUTOGATE_MODE` > `AUTOGATE_POLICY` > `~/.gemini/config/autogate.json` > bundled
defaults.

## Cost and free tier

Local fast paths (file reads, workspace edits, and read-only shell commands) consume zero tokens.
Classified calls average 1,300 to 2,200 input tokens and 0 output tokens, about $0.00015 per call
at $0.10 per 1M input tokens (roughly $0.01/day interactive or $0.08 per 500-call unattended run).

Google AI Studio offers a free tier (around 200 RPM and 10,000 RPD) for testing. Because Google may
use free-tier inputs to improve its products, use a paid API key for private repositories.

## Links

- Source and full documentation: https://github.com/ali-issa/agy-autogate
- Security policy: https://github.com/ali-issa/agy-autogate/blob/main/SECURITY.md
