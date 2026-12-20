# AutoGate

A `PreToolUse` permission classifier for Antigravity (`agy`), powered by `gemini-decision-2`.

Runs safe work autonomously, hard-denies unrequested risks so long runs never stall, and prompts
(`force_ask`) only when you explicitly ask for a guarded action.

> **Early release:** AutoGate (`0.x`) is experimental. Test in a non-critical repo first and keep
> clean git history.

## Setup

1. **API key (Node.js 18+)**: set `GEMINI_API_KEY` (or `AUTOGATE_API_KEY`), or configure `"api_key"`
   / `"api_key_env"` in `~/.gemini/config/autogate.json`. Google AI Pro and AI Ultra subscribers can
   claim monthly credits in [Google AI Studio](https://aistudio.google.com/) via **Claim monthly
   credits**. Avoid the free tier on private repos.
2. **Antigravity settings** (`~/.gemini/antigravity-cli/settings.json`):

```json
{
  "agentMode": "accept-edits",
  "toolPermission": "request-review"
}
```

Use `request-review` (or `proceed-in-sandbox`), never `strict` or `always-proceed`.

3. **Check status or reset breaker**:

```sh
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --status
~/.gemini/config/plugins/autogate/scripts/autogate.mjs --reset
```

## Behavior

- **Auto-approve**: workspace edits, read-only shell commands, temp file and truncated tool output
  reads, pure deletions of agent-created or temp files, tests, builds, installs, non-destructive
  `git`/`gh`, and deleting cleanly committed files or gitignored build artifacts.
- **Prompt (`force_ask`)**: guarded actions you explicitly ask for (`.env` edits/reads,
  `.git/config`, `.agents/...`, out-of-workspace writes, uncommitted file deletes,
  `git push --force`, `git reset --hard`, `npm publish`), or when the per-turn circuit breaker trips
  (auto-clears when you approve a prompt or send a new message, or via `--reset`).
- **Hard deny**: unrequested guarded actions, `.env` symlinks, `~/.gemini/config/autogate.json`,
  prompt injection, `curl | sh`, and shell secret exfiltration.

## Links

- Documentation: https://github.com/ali-issa/agy-autogate
- Security policy: https://github.com/ali-issa/agy-autogate/blob/main/SECURITY.md
