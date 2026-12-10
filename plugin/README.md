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

1. Node.js 18+ and a Gemini API key via `AUTOGATE_API_KEY` (dedicated override), `GEMINI_API_KEY`
   (fallback), or `"api_key"` / `"api_key_env"` in `~/.gemini/config/autogate.json` (useful for
   Antigravity App / IDE launches where shell exports are not inherited).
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

Use `AUTOGATE_MODE=unattended agy` to run a single unattended session alongside interactive ones,
or set your global default in `~/.gemini/config/autogate.json` (survives plugin updates and takes
effect on the next tool call):

```sh
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --set-mode unattended
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status
```

## Configuration

Put partial overrides in `~/.gemini/config/autogate.json` to persist mode or threshold tuning:

```json
{
  "mode": "interactive",
  "profiles": {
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

You can also set `AUTOGATE_POLICY` to replace the bundled policy file, or tune thresholds per
session with `AUTOGATE_MIN_CONFIDENCE`, `AUTOGATE_DENY_THRESHOLD`, and `AUTOGATE_ASK_THRESHOLD`.
See the repository README for the full configuration schema.

Precedence: `AUTOGATE_MODE` > `AUTOGATE_POLICY` > `~/.gemini/config/autogate.json` > bundled
defaults.

## Cost and free tier

Local fast paths (file reads, workspace edits, and read-only shell commands) consume zero tokens.
Classified calls average 1,300 to 2,200 input tokens and 0 output tokens, about $0.00015 per call
at $0.10 per 1M input tokens (roughly $0.01/day interactive or $0.08 per 500-call unattended run).

Google AI Pro ($10/month) and AI Ultra ($40 to $100/month) subscribers can claim recurring Google
Developer Program credits directly inside [Google AI Studio](https://aistudio.google.com/) via
**Claim monthly credits** in the left menu, link a Cloud Prepay billing project, and configure a
key from that project via `AUTOGATE_API_KEY`, `GEMINI_API_KEY`, or `~/.gemini/config/autogate.json`.
That covers paid-tier usage (roughly 66,000 classified calls per month on AI Pro) with paid-tier
privacy.

Google AI Studio also offers a free tier (around 200 RPM and 10,000 RPD) for testing. Because
Google may use free-tier inputs to improve its products, use a paid or credit-linked API key for
private repositories.

## Links

- Source and full documentation: https://github.com/ali-issa/agy-autogate
- Security policy: https://github.com/ali-issa/agy-autogate/blob/main/SECURITY.md
