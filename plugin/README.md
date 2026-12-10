# AutoGate

`PreToolUse` permission classifier hook backed by the Gemini Decisions API (`gemini-decision-1`).

## Required Antigravity settings

1. **Runtime**: Node.js 18+ and `GEMINI_API_KEY` exported in your shell environment.
2. **`toolPermission` in `~/.gemini/antigravity-cli/settings.json`**: set to `"request-review"` or `"proceed-in-sandbox"`. Do **not** use `"strict"` (it overrides hook `"auto_approve"` and prompts on every tool call) or `"always-proceed"` (it fails open on unmatched tools).
3. **`agentMode`**:
   - `"accept-edits"` (or `default`) — `autogate` is the sole autonomous gate for commands.
   - `"auto"` — `autogate` evaluates matched tool calls first, layered over `agy`'s OS terminal sandbox.

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

## Modes

- `AUTOGATE_MODE=interactive` *(default)*: minimal prompts; borderline actions return `ask` (respects Always Allow).
- `AUTOGATE_MODE=unattended`: autonomous unattended runs; never hangs on prompts, deterministically denies out-of-workspace writes, protected configs, destructive `git`/`gh`, and unrecoverable deletions while allowing installs and non-destructive `git`/`gh`.

## Configuration

Set `AUTOGATE_POLICY` to override the bundled `scripts/autogate.json`, or tune thresholds via `AUTOGATE_MIN_CONFIDENCE`, `AUTOGATE_DENY_THRESHOLD`, and `AUTOGATE_ASK_THRESHOLD`.

## Cost and free tier

Local fast paths (`read_file`, in-workspace edits, read-only shell commands) use 0 tokens. Calls sent to `gemini-decision-1` average ~1,300–2,200 input tokens and 0 output tokens (~$0.00015 per classified call at $0.10 / 1M input tokens; ~$0.01/day interactive, ~$0.08 per 500-call unattended run). Google AI Studio offers a free tier (~200 RPM / ~10,000 RPD) for testing, though free-tier inputs may be used by Google to improve products — use a paid API key for private repositories.
