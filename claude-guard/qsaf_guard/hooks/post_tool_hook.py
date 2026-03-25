#!/usr/bin/env python3
# Copyright 2025 Qorvex Consulting — Apache 2.0
"""QSAF Guard — PostToolUse hook.

Invoked by Claude Code after every tool execution.
Scans the tool response for data exfiltration, leaked secrets,
RAG poisoning, output rerouting, and more.

Claude Code passes event data as JSON on stdin:
{
  "session_id":    "...",
  "transcript":    [...],
  "tool_name":     "Bash",
  "tool_input":    {"command": "cat /etc/passwd"},
  "tool_response": "root:x:0:0:root:/root:/bin/bash\n..."
}

Exit codes:
  0  — allow (egress permitted)
  2  — block (suppress response from reaching Claude's context)
"""
from __future__ import annotations

import json
import sys
import time

from qsaf_guard.hooks._base import (
    exit_allow,
    get_session_id,
    handle_decision,
    load_components,
)


def main() -> None:
    # ── Read event data ───────────────────────────────────────────────────────
    try:
        raw  = sys.stdin.read()
        data: dict = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        exit_allow()
        return

    session_id    = get_session_id(data)
    tool_name     = data.get("tool_name", "")
    tool_input    = data.get("tool_input") or {}
    tool_response = data.get("tool_response", "")
    transcript    = data.get("transcript", [])

    # Estimate execution time from transcript if available
    execution_ms: float = 0.0
    if isinstance(tool_response, str):
        execution_ms = 0.0  # not always available post-tool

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
        result   = scanner.scan_post_tool(
            session_id, tool_name, tool_input,
            tool_response, execution_ms, transcript
        )
        decision = policy.decide(result, tool_name=tool_name)
        handle_decision(decision, result, session_id, "post_tool", tool_name, logger)
    except Exception as exc:  # noqa: BLE001
        logger.log_error(session_id, "post_tool", tool_name, str(exc))
        exit_allow()


if __name__ == "__main__":
    main()
