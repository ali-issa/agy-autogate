#!/usr/bin/env python3
"""Validate and package the AutoGate Antigravity plugin bundle."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path
from typing import TypeGuard

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugin"

ALLOWED_FILES: frozenset[str] = frozenset(
    {
        "plugin.json",
        "README.md",
        "hooks.json",
        "assets/logo.svg",
        "scripts/autogate.json",
        "scripts/autogate.mjs",
    }
)
EXECUTABLE_FILES: frozenset[str] = frozenset({"scripts/autogate.mjs"})
REQUIRED_MANIFEST_FIELDS: tuple[str, ...] = (
    "$schema",
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "suggestedPrompts",
)
KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
FORBIDDEN_PREFIXES: tuple[str, ...] = ("antigravity", "gemini", "claude", "cursor")
FIXED_ZIP_TIME: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)


def _is_obj_dict(val: object) -> TypeGuard[dict[object, object]]:
    return isinstance(val, dict)


def _is_obj_list(val: object) -> TypeGuard[list[object]]:
    return isinstance(val, list)


def _load_json_dict(path: Path) -> dict[str, object]:
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not _is_obj_dict(raw):
        raise ValueError(f"{path}: expected JSON object")
    return {str(k): v for k, v in raw.items()}


def _check_sync(errors: list[str]) -> None:
    policy_bytes = (REPO_ROOT / "policy.json").read_bytes()
    for mirror in (
        REPO_ROOT / "go" / "default_policy.json",
        PLUGIN_DIR / "scripts" / "autogate.json",
    ):
        if not mirror.exists() or mirror.read_bytes() != policy_bytes:
            errors.append(f"{mirror.relative_to(REPO_ROOT)} drifted from policy.json; run `make sync-policy`")

    node_bytes = (REPO_ROOT / "node" / "autogate.mjs").read_bytes()
    plugin_script = PLUGIN_DIR / "scripts" / "autogate.mjs"
    if not plugin_script.exists() or plugin_script.read_bytes() != node_bytes:
        errors.append("plugin/scripts/autogate.mjs drifted from node/autogate.mjs; run `make sync-policy`")

    if (PLUGIN_DIR / "policy.json").exists():
        errors.append("plugin/policy.json is reserved by Antigravity and must not exist")


def _check_files(errors: list[str]) -> list[str]:
    actual: set[str] = set()
    for p in PLUGIN_DIR.rglob("*"):
        if p.is_file():
            rel = p.relative_to(PLUGIN_DIR).as_posix()
            actual.add(rel)

    missing = sorted(ALLOWED_FILES - actual)
    extra = sorted(actual - ALLOWED_FILES)
    if missing:
        errors.append(f"missing plugin files: {', '.join(missing)}")
    if extra:
        errors.append(f"unexpected files in plugin/: {', '.join(extra)}")

    for rel in sorted(EXECUTABLE_FILES):
        target = PLUGIN_DIR / rel
        if target.exists() and not (target.stat().st_mode & stat.S_IXUSR):
            errors.append(f"plugin/{rel} must be executable (chmod 755)")

    return sorted(actual & ALLOWED_FILES)


def _check_manifest(errors: list[str], expected_version: str | None) -> str:
    manifest = _load_json_dict(PLUGIN_DIR / "plugin.json")
    for field in REQUIRED_MANIFEST_FIELDS:
        if field not in manifest:
            errors.append(f"plugin/plugin.json missing required field {field!r}")

    name = manifest.get("name")
    if not isinstance(name, str) or not KEBAB_RE.match(name):
        errors.append(f"plugin/plugin.json invalid kebab-case name: {name!r}")
    elif any(name.startswith(p) for p in FORBIDDEN_PREFIXES):
        errors.append(f"plugin/plugin.json name uses reserved prefix: {name!r}")

    display = manifest.get("displayName")
    if not isinstance(display, str) or not display.strip():
        errors.append("plugin/plugin.json displayName must be a non-empty string")
    elif any(display.lower().startswith(p) for p in FORBIDDEN_PREFIXES):
        errors.append(f"plugin/plugin.json displayName uses reserved prefix: {display!r}")

    version = manifest.get("version")
    version_str = version if isinstance(version, str) else ""
    if not SEMVER_RE.match(version_str):
        errors.append(f"plugin/plugin.json invalid semver version: {version!r}")
    if expected_version is not None and version_str != expected_version:
        errors.append(f"plugin/plugin.json version {version_str!r} != expected {expected_version!r}")

    logo = manifest.get("logo")
    if not isinstance(logo, str) or not (PLUGIN_DIR / logo).is_file():
        errors.append(f"plugin/plugin.json logo missing on disk: {logo!r}")

    prompts = manifest.get("suggestedPrompts")
    if not _is_obj_list(prompts) or not (1 <= len(prompts) <= 3):
        errors.append("plugin/plugin.json suggestedPrompts must contain 1 to 3 items")

    for url_field in ("homepage", "repository"):
        url = manifest.get(url_field)
        if not isinstance(url, str) or not url.startswith("https://"):
            errors.append(f"plugin/plugin.json {url_field} must be an https:// URL")

    author = manifest.get("author")
    if not _is_obj_dict(author):
        errors.append("plugin/plugin.json author must be an object")
    else:
        author_url = author.get("url")
        if not isinstance(author_url, str) or not author_url.startswith("https://"):
            errors.append("plugin/plugin.json author.url must be an https:// URL")

    hooks = _load_json_dict(PLUGIN_DIR / "hooks.json")
    hooks_text = json.dumps(hooks)
    if "${PLUGIN_ROOT}" in hooks_text:
        errors.append("plugin/hooks.json must use relative ./scripts/... paths instead of ${PLUGIN_ROOT}")
    if "./scripts/autogate.mjs" not in hooks_text:
        errors.append("plugin/hooks.json must invoke ./scripts/autogate.mjs")

    return version_str


def _build_zip(files: list[str], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in files:
            src = PLUGIN_DIR / rel
            info = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o100755 if rel in EXECUTABLE_FILES else 0o100644
            info.external_attr = mode << 16
            zf.writestr(info, src.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and package AutoGate plugin.")
    parser.add_argument("--check", action="store_true", help="Validate bundle and sync state only")
    parser.add_argument("--expected-version", default=None, help="Require exact manifest version (X.Y.Z)")
    parser.add_argument("--out", default=None, help="Output path for packaged .zip archive")
    args = parser.parse_args()

    errors: list[str] = []
    _check_sync(errors)
    files = _check_files(errors)
    version = _check_manifest(errors, args.expected_version)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.out is not None or not args.check:
        out = Path(args.out) if args.out is not None else REPO_ROOT / "dist" / f"autogate-plugin-v{version}.zip"
        _build_zip(files, out)
        size = os.path.getsize(out)
        print(f"OK  packaged {out} ({len(files)} files, {size} bytes)")
    else:
        print(f"OK  plugin bundle validated (v{version}, {len(files)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
