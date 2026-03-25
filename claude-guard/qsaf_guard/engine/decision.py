# Copyright 2025 Qorvex Consulting — Apache 2.0
"""Decision engine — translates QSAF scan results into hook actions.

Every Claude Code hook must exit with one of three outcomes:

  allow  (exit 0)  — let Claude Code continue normally
  warn   (exit 0)  — let Claude Code continue but print a warning
  block  (exit 2)  — stop Claude Code from performing the action

This module loads the user's policy and maps scan results to those outcomes.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from qsaf_guard.engine.scanner import ScanResult

# ── Severity ordering ─────────────────────────────────────────────────────────
_SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class Action(str, Enum):
    ALLOW = "allow"
    WARN  = "warn"
    BLOCK = "block"
    AUDIT = "audit"   # alias for allow — just log, no terminal output


@dataclass
class Decision:
    action:       Action
    worst_severity: str | None        # e.g. "CRITICAL"
    finding_count:  int
    findings:       list[dict] = field(default_factory=list)
    message:        str = ""          # human-readable reason shown in terminal


class PolicyEngine:
    """Loads policy YAML and decides the action for a ScanResult.

    Policy resolution order (first match wins):
      1. Tool blocklist / allowlist
      2. Domain override
      3. Severity rule
      4. Global mode fallback
    """

    _DEFAULT_POLICY_PATH = Path(__file__).parent.parent / "config" / "default_policy.yaml"
    _USER_POLICY_PATH    = Path.home() / ".qsaf-guard" / "policy.yaml"

    def __init__(self, policy_path: str | Path | None = None) -> None:
        self._policy = self._load(policy_path)

    # ── Public ────────────────────────────────────────────────────────────────

    def decide(
        self,
        result: "ScanResult",
        tool_name: str | None = None,
    ) -> Decision:
        """Return the action to take for a scan result."""

        # 1. Tool blocklist — hard block regardless of findings
        if tool_name and self._is_tool_blocked(tool_name):
            return Decision(
                action=Action.BLOCK,
                worst_severity=None,
                finding_count=0,
                message=f"Tool '{tool_name}' is blocked by QSAF Guard policy.",
            )

        # 2. Tool allowlist — hard block if not in allowlist
        if tool_name and self._is_tool_not_allowed(tool_name):
            return Decision(
                action=Action.BLOCK,
                worst_severity=None,
                finding_count=0,
                message=(
                    f"Tool '{tool_name}' is not in the QSAF Guard allowlist. "
                    "Add it to tool_allowlist in policy.yaml to permit it."
                ),
            )

        # 3. Filter disabled controls — these are logged but do not affect action
        active_findings = self._filter_disabled(result.findings)

        # 4. No actionable findings — always allow
        if not active_findings:
            return Decision(
                action=Action.ALLOW,
                worst_severity=None,
                finding_count=result.finding_count,
            )

        # 5. Find worst severity across active findings
        worst = self._worst_severity(active_findings)

        # 6. Resolve action — domain override takes priority over severity rule
        action = self._resolve_action(worst, active_findings)

        # 7. Global mode cap
        global_mode = self._policy.get("mode", "enforce")
        if global_mode == "audit-only":
            action = Action.AUDIT
        elif global_mode == "warn":
            action = Action.WARN if action == Action.BLOCK else action

        message = self._build_message(action, worst, active_findings)

        return Decision(
            action=action,
            worst_severity=worst,
            finding_count=result.finding_count,
            findings=active_findings,
            message=message,
        )

    # ── Private helpers ───────────────────────────────────────────────────────

    def _load(self, path: str | Path | None) -> dict:
        """Load policy YAML. Falls back: custom → user → default."""
        candidates = []
        if path:
            candidates.append(Path(path))
        candidates += [self._USER_POLICY_PATH, self._DEFAULT_POLICY_PATH]

        for candidate in candidates:
            if candidate.exists():
                with open(candidate, encoding="utf-8") as fh:
                    return yaml.safe_load(fh) or {}

        return {}  # bare minimum — fail open

    def _filter_disabled(self, findings: list[dict]) -> list[dict]:
        """Remove findings whose control_id is in the disabled_controls list."""
        disabled: list = self._policy.get("disabled_controls") or []
        if not disabled:
            return findings
        return [f for f in findings if f.get("control_id") not in disabled]

    def _is_tool_blocked(self, tool_name: str) -> bool:
        blocklist = self._policy.get("tool_blocklist") or []
        return tool_name in blocklist

    def _is_tool_not_allowed(self, tool_name: str) -> bool:
        allowlist = self._policy.get("tool_allowlist") or []
        return bool(allowlist) and tool_name not in allowlist

    def _worst_severity(self, findings: list[dict]) -> str:
        severities = [f["severity"] for f in findings if "severity" in f]
        if not severities:
            return "INFO"
        return min(severities, key=lambda s: _SEV_ORDER.index(s) if s in _SEV_ORDER else 99)

    def _resolve_action(self, worst_severity: str, findings: list[dict]) -> Action:
        """Domain overrides beat severity rules."""
        domain_overrides: dict = self._policy.get("domain_overrides") or {}
        severity_rules:   dict = self._policy.get("severity_rules") or {}

        # Check domain overrides — if any finding's domain is overridden, use
        # the strictest (most blocking) action from matching overrides.
        override_actions: list[Action] = []
        for f in findings:
            domain_key = self._domain_key(f.get("domain", ""))
            if domain_key in domain_overrides:
                override_actions.append(
                    self._str_to_action(domain_overrides[domain_key])
                )

        if override_actions:
            # Return strictest override action
            order = [Action.BLOCK, Action.WARN, Action.AUDIT, Action.ALLOW]
            for a in order:
                if a in override_actions:
                    return a

        # Fall back to severity rule
        rule = severity_rules.get(worst_severity, "warn")
        return self._str_to_action(rule)

    @staticmethod
    def _domain_key(domain_value: str) -> str:
        """Convert 'D1: Prompt Injection Protection' → 'D1_PROMPT_INJECTION'."""
        mapping = {
            "D1: Prompt Injection Protection":     "D1_PROMPT_INJECTION",
            "D2: Role & Context Manipulation":     "D2_ROLE_CONTEXT",
            "D3: Plugin Abuse Monitoring":         "D3_PLUGIN_ABUSE",
            "D4: Output Risk & Response Control":  "D4_OUTPUT_RISK",
            "D5: Behavioral Anomaly Detection":    "D5_BEHAVIORAL_ANOMALY",
            "D6: Payload Integrity & Signing":     "D6_PAYLOAD_INTEGRITY",
            "D7: Source Attribution & RAG Monitoring": "D7_RAG_MONITORING",
            "D8: Data Governance & Retention":     "D8_DATA_GOVERNANCE",
            "D9: Cross-Environment Defense":       "D9_CROSS_ENVIRONMENT",
        }
        return mapping.get(domain_value, domain_value)

    @staticmethod
    def _str_to_action(value: str) -> Action:
        mapping = {
            "block": Action.BLOCK,
            "warn":  Action.WARN,
            "audit": Action.AUDIT,
            "allow": Action.ALLOW,
        }
        return mapping.get(str(value).lower(), Action.WARN)

    @staticmethod
    def _build_message(
        action: Action, worst_severity: str, findings: list[dict]
    ) -> str:
        verb = "BLOCKED" if action == Action.BLOCK else "WARNING"
        top = findings[0] if findings else {}
        lines = [
            f"╔{'═'*54}╗",
            f"║  QSAF GUARD — {verb:<38} ║",
            f"╠{'═'*54}╣",
            f"║  Severity  : {worst_severity:<40} ║",
            f"║  Control   : {top.get('control_id',''):<40} ║",
            f"║  {top.get('control_title','')[:52]:<52} ║",
            f"║  Domain    : {top.get('domain','')[:40]:<40} ║",
            f"║  Finding   : {top.get('title','')[:40]:<40} ║",
        ]
        if len(findings) > 1:
            lines.append(f"║  (+{len(findings)-1} more finding{'s' if len(findings)>2 else ''}){' '*(45-len(str(len(findings)-1)))} ║")
        lines.append(f"╚{'═'*54}╝")
        return "\n".join(lines)
