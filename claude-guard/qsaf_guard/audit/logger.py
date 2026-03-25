# Copyright 2025 Qorvex Consulting — Apache 2.0
"""Audit logger — writes every QSAF Guard event to a structured JSON Lines file.

Format: one JSON object per line (JSON Lines / NDJSON).
Each line is a complete, self-contained audit record.

Log rotation is handled automatically when the file exceeds max_size_mb.
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qsaf_guard.engine.decision import Decision
    from qsaf_guard.engine.scanner import ScanResult

_DEFAULT_LOG_PATH = Path.home() / ".qsaf-guard" / "audit.jsonl"
_DEFAULT_MAX_MB   = 50
_DEFAULT_KEEP     = 5


class AuditLogger:
    """Thread-safe append-only audit logger with automatic log rotation.

    Usage
    -----
    logger = AuditLogger()
    logger.log(session_id, event_type, tool_name, result, decision)
    """

    def __init__(
        self,
        log_path: str | Path | None = None,
        max_size_mb: int = _DEFAULT_MAX_MB,
        keep_rotated: int = _DEFAULT_KEEP,
    ) -> None:
        self._path        = Path(log_path or _DEFAULT_LOG_PATH).expanduser()
        self._max_bytes   = max_size_mb * 1024 * 1024
        self._keep        = keep_rotated
        self._path.parent.mkdir(parents=True, exist_ok=True)

    # ── Public ────────────────────────────────────────────────────────────────

    def log(
        self,
        session_id: str,
        event_type: str,
        tool_name: str | None,
        result: "ScanResult",
        decision: "Decision",
    ) -> None:
        """Write one audit record to the log file."""
        record = {
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "session_id":     session_id,
            "event_type":     event_type,           # prompt | pre_tool | post_tool
            "tool_name":      tool_name,
            "assessment_id":  result.assessment_id,
            "action":         decision.action.value, # allow | warn | block | audit
            "risk_score":     round(result.risk_score, 1),
            # Log only active (non-disabled) findings — disabled controls are
            # excluded from action decisions and should not clutter the audit trail.
            "finding_count":  len(decision.findings),
            "worst_severity": decision.worst_severity,
            "scan_ms":        result.duration_ms,
            "findings": [
                {
                    "control_id":    f["control_id"],
                    "control_title": f["control_title"],
                    "severity":      f["severity"],
                    "domain":        f["domain"],
                    "title":         f["title"],
                    "evidence":      f.get("evidence", ""),
                }
                for f in decision.findings
            ],
        }
        if result.error:
            record["error"] = result.error

        self._rotate_if_needed()
        self._write(record)

    def log_error(
        self,
        session_id: str,
        event_type: str,
        tool_name: str | None,
        error: str,
    ) -> None:
        """Write an error record when the hook itself fails."""
        record = {
            "timestamp":  datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "event_type": event_type,
            "tool_name":  tool_name,
            "action":     "error",
            "error":      error,
        }
        self._write(record)

    def tail(self, n: int = 50) -> list[dict]:
        """Return the last N audit records (for dashboard / CLI status)."""
        if not self._path.exists():
            return []
        from collections import deque
        last_lines: deque[str] = deque(maxlen=n)
        with open(self._path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last_lines.append(line)
        records = []
        for line in last_lines:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return records

    # ── Private ───────────────────────────────────────────────────────────────

    def _write(self, record: dict) -> None:
        try:
            with open(self._path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            # Never crash Claude Code — just warn to stderr
            print(f"[QSAF Guard] audit log write failed: {exc}", file=sys.stderr)

    def _rotate_if_needed(self) -> None:
        if not self._path.exists():
            return
        if self._path.stat().st_size < self._max_bytes:
            return

        # Rotate: audit.jsonl → audit.1.jsonl → audit.2.jsonl …
        for i in range(self._keep - 1, 0, -1):
            src  = self._path.with_suffix(f".{i}.jsonl")
            dest = self._path.with_suffix(f".{i+1}.jsonl")
            if src.exists():
                src.rename(dest)

        self._path.rename(self._path.with_suffix(".1.jsonl"))
