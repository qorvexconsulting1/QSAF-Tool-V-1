# Copyright 2025 Qorvex Consulting — Apache 2.0
"""Shared hook base — common setup used by all three hook scripts."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# ── Repo root on sys.path so we can import qsaf + qsaf_guard ─────────────────
_HOOKS_DIR  = Path(__file__).resolve().parent
_GUARD_DIR  = _HOOKS_DIR.parent.parent          # claude-guard/
_REPO_ROOT  = _GUARD_DIR.parent                 # qsaf-control-book/

for _p in [str(_REPO_ROOT), str(_GUARD_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qsaf_guard.audit.logger   import AuditLogger
from qsaf_guard.engine.decision import Action, PolicyEngine
from qsaf_guard.engine.scanner  import Scanner


def get_session_id(data: dict) -> str:
    return data.get("session_id") or os.getenv("CLAUDE_SESSION_ID", "unknown")


def load_components() -> tuple[Scanner, PolicyEngine, AuditLogger]:
    scanner  = Scanner()
    policy   = PolicyEngine()
    logger   = AuditLogger(
        log_path=_resolve_log_path(policy),
    )
    return scanner, policy, logger


def _resolve_log_path(policy: PolicyEngine) -> str | None:
    raw = policy._policy.get("audit", {}).get("log_path")
    if raw:
        return str(Path(str(raw)).expanduser())
    return None


def exit_allow() -> None:
    sys.exit(0)


def exit_block(message: str) -> None:
    """Exit with code 2 — Claude Code interprets this as a block."""
    print(json.dumps({"decision": "block", "reason": message}))
    sys.exit(2)


def exit_warn(message: str) -> None:
    """Exit 0 but write feedback — Claude Code shows it as a warning."""
    print(json.dumps({
        "decision":       "allow",
        "suppressOutput": False,
        "reason":         message,
    }))
    sys.exit(0)


def handle_decision(decision, result, session_id, event_type, tool_name, logger):
    """Log the result and exit with the correct code."""
    logger.log(session_id, event_type, tool_name, result, decision)

    if decision.action == Action.BLOCK:
        exit_block(decision.message)
    elif decision.action == Action.WARN:
        exit_warn(decision.message)
    else:
        exit_allow()
