# AutoGate

A `PreToolUse` permission classifier for Antigravity (`agy`), powered by `gemini-decision-1`.

Runs safe work autonomously, hard-denies unrequested risks so long runs never stall, and prompts
(`force_ask`) only when you explicitly ask for a guarded action.

> **Early release:** AutoGate (`0.x`) is experimental. Test in a non-critical repo first and keep
> clean git history.

## Setup

1. **API key (Node.js 18+)**: set `GEMINI_API_KEY` (or `AUTOGATE_API_KEY`), or configure `"api_key"`
   / `"api_key_env"` in `~/.gemini/config/autogate.json`. Google AI Pro ($10/mo) and AI Ultra
   subscribers can claim monthly credits in [Google AI Studio](https://aistudio.google.com/) via
   **Claim monthly credits**.
2. **Antigravity settings** (`~/.gemini/antigravity-cli/settings.json`):

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

Use `request-review` (or `proceed-in-sandbox`), never `strict` or `always-proceed`.

3. **Check status**:

```sh
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status
```

## Behavior

- **Auto-approve**: workspace edits, read-only shell commands, temp file reads, tests, builds,
  installs, non-destructive `git`/`gh`, and deleting cleanly committed or agent-created files.
- **Prompt (`force_ask`)**: guarded actions you explicitly ask for (`.env` edits/reads,
  `.git/config`, `.agents/...`, out-of-workspace writes, uncommitted file deletes,
  `git push --force`, `git reset --hard`, `npm publish`).
- **Hard deny**: unrequested guarded actions, `.env` symlinks, `~/.gemini/config/autogate.json`,
  prompt injection, `curl | sh`, and shell secret exfiltration.

## Cost

Local fast paths use zero tokens. Classified calls cost ~$0.00016 each ($0.10 / 1M input tokens, 0
output tokens), roughly $0.01/day. Avoid the Google AI Studio free tier on private repos.

## Links

- Documentation: https://github.com/ali-issa/agy-autogate
- Security policy: https://github.com/ali-issa/agy-autogate/blob/main/SECURITY.md
