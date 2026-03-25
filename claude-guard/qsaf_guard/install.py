#!/usr/bin/env python3
# Copyright 2025 Qorvex Consulting — Apache 2.0
"""QSAF Guard CLI — install, uninstall, status, and audit log viewer.

Usage
-----
  python -m qsaf_guard install      # configure Claude Code hooks
  python -m qsaf_guard uninstall    # remove hooks from Claude Code
  python -m qsaf_guard status       # show current hook configuration
  python -m qsaf_guard audit        # tail the audit log (last 20 events)
  python -m qsaf_guard audit --n 50 # tail last 50 events
"""
from __future__ import annotations

import argparse
import io
import json
import shutil
import sys
from pathlib import Path
from datetime import datetime

# Force UTF-8 output on Windows so Unicode symbols (✓ ✗ —) don't crash
if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf-8-sig"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# ── Paths ─────────────────────────────────────────────────────────────────────
_GUARD_DIR   = Path(__file__).resolve().parent        # qsaf_guard/
_CLAUDE_DIR  = Path.home() / ".claude"
_SETTINGS    = _CLAUDE_DIR / "settings.json"
_USER_POLICY = Path.home() / ".qsaf-guard" / "policy.yaml"
_DEFAULT_POL = _GUARD_DIR / "config" / "default_policy.yaml"

# Hook script paths (absolute)
_HOOK_SCRIPTS = {
    "UserPromptSubmit": _GUARD_DIR / "hooks" / "prompt_hook.py",
    "PreToolUse":       _GUARD_DIR / "hooks" / "pre_tool_hook.py",
    "PostToolUse":      _GUARD_DIR / "hooks" / "post_tool_hook.py",
}

_PYTHON = sys.executable  # use the same Python that runs this script


# ── Helpers ───────────────────────────────────────────────────────────────────

def _load_settings() -> dict:
    if _SETTINGS.exists():
        try:
            return json.loads(_SETTINGS.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {}


def _save_settings(data: dict) -> None:
    _CLAUDE_DIR.mkdir(parents=True, exist_ok=True)
    _SETTINGS.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _hook_command(script: Path) -> str:
    return f"{_PYTHON} {script}"


# ── Commands ──────────────────────────────────────────────────────────────────

def cmd_install(args) -> None:
    print("╔══════════════════════════════════════════╗")
    print("║       QSAF Guard — Installing            ║")
    print("╚══════════════════════════════════════════╝\n")

    # 1. Verify hook scripts exist
    for event, script in _HOOK_SCRIPTS.items():
        if not script.exists():
            print(f"  ✗ Hook script not found: {script}")
            print("    Make sure you are running from inside the claude-guard directory.")
            sys.exit(1)
        print(f"  ✓ Hook script found: {script.name}")

    # 2. Copy default policy if user has none
    if not _USER_POLICY.exists():
        _USER_POLICY.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(_DEFAULT_POL, _USER_POLICY)
        print(f"\n  ✓ Default policy copied to: {_USER_POLICY}")
    else:
        print(f"\n  ✓ Existing policy kept:     {_USER_POLICY}")

    # 3. Load existing Claude Code settings
    settings = _load_settings()
    hooks: dict = settings.setdefault("hooks", {})

    # 4. Register each hook event
    for event, script in _HOOK_SCRIPTS.items():
        hook_list: list = hooks.setdefault(event, [])
        command = _hook_command(script)

        # Avoid duplicates
        existing_cmds = [h.get("command", "") for h in hook_list if isinstance(h, dict)]
        if command not in existing_cmds:
            hook_list.append({"command": command})
            print(f"  ✓ Registered hook: {event}")
        else:
            print(f"  ⟳ Hook already registered: {event}")

    # 5. Save
    _save_settings(settings)

    print(f"\n  ✓ Hooks written to: {_SETTINGS}")
    print("\n┌──────────────────────────────────────────┐")
    print("│  QSAF Guard is now active.               │")
    print("│  All Claude Code sessions are protected. │")
    print("│                                          │")
    print("│  To view live audit log:                 │")
    print("│    python -m qsaf_guard audit            │")
    print("│                                          │")
    print("│  To customise policy:                    │")
    print(f"│    {str(_USER_POLICY)[:40]:<40} │")
    print("└──────────────────────────────────────────┘\n")


def cmd_uninstall(args) -> None:
    print("QSAF Guard — Uninstalling hooks...\n")
    settings = _load_settings()
    hooks: dict = settings.get("hooks", {})
    removed = 0

    for event, script in _HOOK_SCRIPTS.items():
        command = _hook_command(script)
        hook_list: list = hooks.get(event, [])
        before = len(hook_list)
        hooks[event] = [
            h for h in hook_list
            if not (isinstance(h, dict) and h.get("command") == command)
        ]
        if len(hooks[event]) < before:
            print(f"  ✓ Removed hook: {event}")
            removed += 1

    _save_settings(settings)
    if removed:
        print(f"\n  ✓ {removed} hook(s) removed. Claude Code sessions are no longer scanned.")
    else:
        print("  No QSAF Guard hooks found to remove.")


def cmd_status(args) -> None:
    print("QSAF Guard — Status\n")
    settings = _load_settings()
    hooks = settings.get("hooks", {})

    active = 0
    for event, script in _HOOK_SCRIPTS.items():
        command = _hook_command(script)
        hook_list = hooks.get(event, [])
        is_active = any(
            isinstance(h, dict) and h.get("command") == command
            for h in hook_list
        )
        status = "✓ ACTIVE" if is_active else "✗ NOT INSTALLED"
        print(f"  {status:<14}  {event}")
        if is_active:
            active += 1

    print()
    if active == 3:
        print("  Status: FULLY PROTECTED — all 3 hook points active")
    elif active > 0:
        print(f"  Status: PARTIAL — {active}/3 hook points active. Run 'install' to fix.")
    else:
        print("  Status: NOT PROTECTED — run 'python -m qsaf_guard install'")

    print(f"\n  Settings file : {_SETTINGS}")
    print(f"  Policy file   : {_USER_POLICY} {'(exists)' if _USER_POLICY.exists() else '(using default)'}")

    audit_log = Path.home() / ".qsaf-guard" / "audit.jsonl"
    if audit_log.exists():
        size_kb = audit_log.stat().st_size / 1024
        print(f"  Audit log     : {audit_log} ({size_kb:.1f} KB)")
    else:
        print(f"  Audit log     : {audit_log} (no events yet)")


def cmd_audit(args) -> None:
    from qsaf_guard.audit.logger import AuditLogger
    n = getattr(args, "n", 20)
    logger = AuditLogger()
    records = logger.tail(n)

    if not records:
        print("No audit events found yet.")
        print("Start a Claude Code session to begin scanning.")
        return

    print(f"QSAF Guard — Last {len(records)} audit events\n")
    print(f"  {'TIME':<26}  {'ACTION':<7}  {'EVENT':<12}  {'TOOL':<14}  {'FINDINGS':<8}  {'SEVERITY'}")
    print(f"  {'-'*26}  {'-'*7}  {'-'*12}  {'-'*14}  {'-'*8}  {'-'*8}")

    for r in records:
        ts      = r.get("timestamp", "")[:19].replace("T", " ")
        action  = r.get("action", "").upper()
        event   = r.get("event_type", "")
        tool    = r.get("tool_name") or "—"
        count   = r.get("finding_count", 0)
        sev     = r.get("worst_severity") or "—"

        action_fmt = f"\033[91m{action}\033[0m" if action == "BLOCK" else (
                     f"\033[93m{action}\033[0m" if action == "WARN" else action)

        print(f"  {ts:<26}  {action:<7}  {event:<12}  {tool:<14}  {count:<8}  {sev}")

    print()


def cmd_watch(args) -> None:
    from qsaf_guard.watch import run_watch
    run_watch(
        log_path=getattr(args, "log", None),
        max_rows=getattr(args, "n", 25),
    )


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m qsaf_guard",
        description="QSAF Guard — Claude Code security layer",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("install",   help="Install hooks into Claude Code")
    sub.add_parser("uninstall", help="Remove hooks from Claude Code")
    sub.add_parser("status",    help="Show hook status")

    audit_p = sub.add_parser("audit", help="Tail the audit log")
    audit_p.add_argument("--n", type=int, default=20, help="Number of events to show")

    watch_p = sub.add_parser("watch", help="Live real-time security dashboard (requires rich)")
    watch_p.add_argument("--n",   type=int,  default=25,   help="Max visible rows in event table")
    watch_p.add_argument("--log", type=str,  default=None, help="Path to audit log (default: ~/.qsaf-guard/audit.jsonl)")

    args = parser.parse_args()

    commands = {
        "install":   cmd_install,
        "uninstall": cmd_uninstall,
        "status":    cmd_status,
        "audit":     cmd_audit,
        "watch":     cmd_watch,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
