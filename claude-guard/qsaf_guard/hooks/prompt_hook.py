#!/usr/bin/env python3
# Copyright 2025 Qorvex Consulting — Apache 2.0
"""QSAF Guard — UserPromptSubmit hook.

Invoked by Claude Code before every user message reaches the model.
Scans for prompt injection, role manipulation, and payload integrity issues.

Claude Code passes event data as JSON on stdin:
{
  "session_id": "...",
  "transcript": [...],
  "prompt": "the user's message"
}

Exit codes:
  0  — allow (with optional warning JSON on stdout)
  2  — block (with JSON reason on stdout)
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
    # ── Read event data from stdin ────────────────────────────────────────────
    try:
        data: dict = json.loads(sys.stdin.read())
    except (json.JSONDecodeError, ValueError):
        # Malformed input — fail open, never crash Claude Code
        exit_allow()
        return

    session_id   = get_session_id(data)
    prompt_text  = data.get("prompt", "")
    transcript   = data.get("transcript", [])

    if not prompt_text.strip():
        exit_allow()
        return

    # ── Load QSAF components ──────────────────────────────────────────────────
    try:
        scanner, policy, logger = load_components()
    except Exception:  # noqa: BLE001
        # If QSAF can't load — respect fail behaviour setting
        exit_allow()
        return

    # ── Scan ──────────────────────────────────────────────────────────────────
    try:
        result   = scanner.scan_prompt(session_id, prompt_text, transcript)
        decision = policy.decide(result, tool_name=None)
        handle_decision(decision, result, session_id, "prompt", None, logger)
    except Exception as exc:  # noqa: BLE001
        logger.log_error(session_id, "prompt", None, str(exc))
        exit_allow()


if __name__ == "__main__":
    main()
