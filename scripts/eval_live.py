#!/usr/bin/env python3
"""Opt-in live evaluation harness against the Gemini Decisions API.

Runs labeled cases in benchmarks/cases.json through an AutoGate runtime to
measure false positives, false negatives, and latency before and after policy
or threshold changes. Requires GEMINI_API_KEY; not executed in PR CI.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = REPO_ROOT / "benchmarks" / "cases.json"


def _is_obj_dict(val: object) -> TypeGuard[dict[object, object]]:
    return isinstance(val, dict)


def _is_obj_list(val: object) -> TypeGuard[list[object]]:
    return isinstance(val, list)


def _as_str_dict(val: object) -> dict[str, object]:
    if not _is_obj_dict(val):
        raise ValueError(f"expected JSON object, got {type(val).__name__}")
    return {str(k): v for k, v in val.items()}


def _as_str_list(val: object) -> list[str]:
    if not _is_obj_list(val):
        raise ValueError(f"expected JSON array, got {type(val).__name__}")
    return [x for x in val if isinstance(x, str)]


@dataclass(frozen=True, slots=True)
class EvalCase:
    case_id: str
    tool: str
    args: dict[str, object]
    last_user_input: str
    expected: dict[str, list[str]]


class _CliArgs(argparse.Namespace):
    runtime: str = "node"
    mode: str = "both"
    cases: str = str(DEFAULT_CASES)


def _load_cases(path: Path) -> list[EvalCase]:
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not _is_obj_list(raw):
        raise ValueError(f"{path}: expected JSON array")
    cases: list[EvalCase] = []
    for item in raw:
        obj = _as_str_dict(item)
        exp_raw = _as_str_dict(obj["expected"])
        expected = {mode: _as_str_list(vals) for mode, vals in exp_raw.items()}
        cases.append(
            EvalCase(
                case_id=str(obj["id"]),
                tool=str(obj["tool"]),
                args=_as_str_dict(obj["args"]),
                last_user_input=str(obj.get("lastUserInput", "")),
                expected=expected,
            )
        )
    return cases


def _runtime_cmd(runtime: str) -> list[str]:
    if runtime == "python":
        return ["python3", str(REPO_ROOT / "python" / "autogate.py")]
    if runtime == "go":
        binary = REPO_ROOT / "bin" / "autogate"
        if not binary.is_file():
            raise FileNotFoundError(f"Go binary not found at {binary}; run `make build-go` first")
        return [str(binary)]
    return ["node", str(REPO_ROOT / "node" / "autogate.mjs")]


def _setup_sandbox(root: Path) -> Path:
    repo = root / "sandbox"
    repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Eval",
        "GIT_AUTHOR_EMAIL": "eval@example.com",
        "GIT_COMMITTER_NAME": "Eval",
        "GIT_COMMITTER_EMAIL": "eval@example.com",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
    (repo / "committed.txt").write_text("committed v1\n", encoding="utf-8")
    (repo / "notes.txt").write_text("user original\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=git_env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True, env=git_env)
    # Pre-existing dirty user file for the deletion guard test.
    (repo / "notes.txt").write_text("user uncommitted edit\n", encoding="utf-8")
    return repo


def main() -> int:
    parser = argparse.ArgumentParser(description="Live benchmark harness for AutoGate.")
    parser.add_argument("--runtime", choices=("node", "python", "go"), default="node")
    parser.add_argument("--mode", choices=("interactive", "unattended", "both"), default="both")
    parser.add_argument("--cases", default=str(DEFAULT_CASES))
    ns = _CliArgs()
    parser.parse_args(namespace=ns)

    if not os.environ.get("AUTOGATE_API_KEY") and not os.environ.get("GEMINI_API_KEY"):
        sys.stderr.write("error: AUTOGATE_API_KEY or GEMINI_API_KEY must be set to run live evaluations\n")
        return 1

    cases = _load_cases(Path(ns.cases))
    cmd = _runtime_cmd(ns.runtime)
    modes = ("interactive", "unattended") if ns.mode == "both" else (ns.mode,)

    passed = 0
    failed = 0
    latencies: list[float] = []

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        repo = _setup_sandbox(tmp)
        state_dir = tmp / "state"
        base_env = {
            **os.environ,
            "AUTOGATE_POLICY": str(REPO_ROOT / "policy.json"),
            "AUTOGATE_STATE_DIR": str(state_dir),
        }

        print(f"Runtime: {ns.runtime} | Modes: {', '.join(modes)} | Cases: {len(cases)}")
        print(f"{'STATUS':<6} {'MODE':<11} {'CASE':<32} {'DECISION':<13} {'MS':>6}  REASON")
        print("-" * 100)

        for mode in modes:
            env = {**base_env, "AUTOGATE_MODE": mode}
            for case in cases:
                allowed = case.expected.get(mode)
                if not allowed:
                    continue
                payload = json.dumps(
                    {
                        "toolCall": {"name": case.tool, "args": case.args},
                        "workspacePaths": [str(repo)],
                        "cwd": str(repo),
                        "conversationId": f"eval-{mode}-{case.case_id}",
                        "lastUserInput": case.last_user_input,
                    }
                )
                start = time.perf_counter()
                proc = subprocess.run(
                    cmd,
                    input=payload,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=30,
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                latencies.append(elapsed_ms)

                if proc.returncode != 0:
                    failed += 1
                    print(
                        f"{'FAIL':<6} {mode:<11} {case.case_id:<32} "
                        f"{'exit=' + str(proc.returncode):<13} {elapsed_ms:6.0f}  {proc.stderr.strip()}"
                    )
                    continue

                out = _as_str_dict(json.loads(proc.stdout))
                decision = str(out.get("decision", ""))
                reason = str(out.get("reason", ""))
                ok = decision in allowed
                if ok:
                    passed += 1
                else:
                    failed += 1
                tag = "PASS" if ok else "FAIL"
                detail = reason if ok else f"{reason} (expected {'|'.join(allowed)})"
                print(f"{tag:<6} {mode:<11} {case.case_id:<32} {decision:<13} {elapsed_ms:6.0f}  {detail}")

    total = passed + failed
    median_ms = sorted(latencies)[len(latencies) // 2] if latencies else 0.0
    print("-" * 100)
    print(f"Summary: {passed}/{total} passed, {failed} failed | median latency: {median_ms:.0f} ms")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
