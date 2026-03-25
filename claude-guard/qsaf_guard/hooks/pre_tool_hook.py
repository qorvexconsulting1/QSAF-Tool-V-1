#!/usr/bin/env python3
# Copyright 2025 Qorvex Consulting — Apache 2.0
"""QSAF Guard — PreToolUse hook.

Invoked by Claude Code before every tool execution (Bash, Read, Write, etc.).
Scans for plugin abuse, dangerous commands, sensitive file access, and more.

Claude Code passes event data as JSON on stdin:
{
  "session_id": "...",
  "transcript": [...],
  "tool_name":  "Bash",
  "tool_input": {"command": "rm -rf /"}
}

Exit codes:
  0  — allow
  2  — block
"""
from __future__ import annotations

import json
import sys

from qsaf_guard.hooks._base import (
    exit_allow,
    get_session_id,
    handle_decision,
    load_components,
)


def main() -> None:
    # ── Read event data ───────────────────────────────────────────────────────
    try:
        data: dict = json.loads(sys.stdin.read())
    except (json.JSONDecodeError, ValueError):
        exit_allow()
        return

    session_id = get_session_id(data)
    tool_name  = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    transcript = data.get("transcript", [])

    if not tool_name:
        exit_allow()
        return

    # ── Load QSAF components ──────────────────────────────────────────────────
    try:
        scanner, policy, logger = load_components()
    except Exception:  # noqa: BLE001
        exit_allow()
        return

    # ── Scan ──────────────────────────────────────────────────────────────────
    try:
        result   = scanner.scan_pre_tool(session_id, tool_name, tool_input, transcript)
        decision = policy.decide(result, tool_name=tool_name)
        handle_decision(decision, result, session_id, "pre_tool", tool_name, logger)
    except Exception as exc:  # noqa: BLE001
        logger.log_error(session_id, "pre_tool", tool_name, str(exc))
        exit_allow()


if __name__ == "__main__":
    main()
