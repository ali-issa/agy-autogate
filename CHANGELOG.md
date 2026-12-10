# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
