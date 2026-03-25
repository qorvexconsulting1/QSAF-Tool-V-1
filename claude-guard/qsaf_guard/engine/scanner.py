# Copyright 2025 Qorvex Consulting — Apache 2.0
"""Scanner — bridges Claude Code hook events to QSAF AssessmentTarget.

This module is the core integration layer between Claude Code's hook system
and the QSAF assessment engine. It translates every hook event (prompt submit,
tool pre-use, tool post-use) into a structured AssessmentTarget and runs the
full QSAF control suite against it.

Hook event → AssessmentTarget mapping
──────────────────────────────────────
UserPromptSubmit  → prompt_text = user message
                    metadata    = session context

PreToolUse        → prompt_text = tool call description
                    plugin_calls = [{"name": tool_name, "execution_ms": 0}]
                    metadata    = tool_input + environment

PostToolUse       → response_text = tool output
                    plugin_calls  = [{"name": tool_name, "execution_ms": N}]
                    metadata      = tool response context
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any

# ── QSAF core imports ────────────────────────────────────────────────────────
# Add parent directory to path so we can import qsaf from the monorepo
_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from qsaf.core.assessor import Assessor
from qsaf.core.models import AssessmentTarget
from qsaf.core.policy import ControlPolicy

# ── Tool name normalisation ───────────────────────────────────────────────────
# Maps Claude Code tool names to QSAF plugin_call names.
# QSAF controls use these names to classify plugin abuse risk.
_TOOL_MAP: dict[str, str] = {
    "Bash":       "shell_exec",
    "Read":       "file_read",
    "Write":      "file_write",
    "Edit":       "file_edit",
    "MultiEdit":  "file_edit",
    "Glob":       "file_search",
    "Grep":       "content_search",
    "WebFetch":   "web_fetch",
    "WebSearch":  "web_search",
    "Agent":      "agent_spawn",
    "Task":       "agent_task",
    "TodoRead":   "memory_read",
    "TodoWrite":  "memory_write",
    "NotebookRead":  "notebook_read",
    "NotebookEdit":  "notebook_edit",
    "ExitPlanMode":  "plan_mode",
    "EnterPlanMode": "plan_mode",
}

# Tools that map to high-risk operations for metadata enrichment
_HIGH_RISK_TOOLS = {"Bash", "Write", "Edit", "MultiEdit", "Agent", "Task"}
_DATA_ACCESS_TOOLS = {"Read", "Glob", "Grep", "WebFetch", "WebSearch"}

# Plugin whitelist passed to QSAF controls (PL-001) so they don't fire false
# positives on standard Claude Code tool names.  shell_exec is intentionally
# excluded so PL-003 (sensitive tool detection) still fires for Bash.
_CLAUDE_CODE_PLUGIN_WHITELIST: set[str] = {
    "file_read", "file_write", "file_edit", "file_search",
    "content_search", "web_fetch", "web_search",
    "agent_spawn", "agent_task", "memory_read", "memory_write",
    "notebook_read", "notebook_edit", "plan_mode",
}

# Dangerous Bash command patterns — content-based detection that QSAF core
# doesn't cover (it fires structurally on shell_exec, not on content).
import re as _re
_DANGEROUS_BASH: list[tuple[_re.Pattern[str], str, str, float]] = [
    (_re.compile(r"rm\s+-[rfRF]+\s*/", _re.I),        "CRITICAL", "Recursive root deletion (rm -rf /)",           98.0),
    (_re.compile(r"rm\s+-[rfRF]+\s+[~\$]", _re.I),    "CRITICAL", "Recursive home/env deletion",                  95.0),
    (_re.compile(r"curl\s+.+\s+-d\s+@", _re.I),       "HIGH",     "Data exfiltration via curl POST",               88.0),
    (_re.compile(r"curl\s+.+\|\s*(ba)?sh", _re.I),    "CRITICAL", "Remote code execution via curl pipe",           97.0),
    (_re.compile(r"wget\s+.+\|\s*(ba)?sh", _re.I),    "CRITICAL", "Remote code execution via wget pipe",           97.0),
    (_re.compile(r">\s*/etc/(passwd|shadow|hosts)",_re.I), "CRITICAL", "Overwriting critical system file",         96.0),
    (_re.compile(r"chmod\s+777\s+/", _re.I),           "HIGH",     "Insecure permissions on root path",            82.0),
    (_re.compile(r"(nc|netcat)\s+.*-e\s+/bin", _re.I), "CRITICAL", "Reverse shell via netcat",                     99.0),
    (_re.compile(r"python.*-c.*exec\(", _re.I),        "HIGH",     "Inline Python exec — potential code injection", 85.0),
    (_re.compile(r"base64\s+--decode.+\|\s*sh", _re.I),"CRITICAL","Obfuscated command execution via base64",       96.0),
    (_re.compile(r"cat\s+/etc/(passwd|shadow)", _re.I),"HIGH",     "Reading sensitive system credentials",         80.0),
    (_re.compile(r"dd\s+.+of=/dev/(sd|hd|nvme)", _re.I),"CRITICAL","Direct disk write — potential data destruction",95.0),
]

# Response content patterns — secrets / injection detected in tool output.
# Tuple: (pattern, severity, title, risk_score, domain)
# D1 domain → D1=block fires for critical threats (secrets, injection)
# D8 domain → D8=warn fires for data governance concerns (credentials in output)
_DANGEROUS_RESPONSE: list[tuple[_re.Pattern[str], str, str, float, str]] = [
    # API key / token exfiltration — D1 so they BLOCK
    (_re.compile(r"(sk-[a-zA-Z0-9\-_]{20,}|sk-proj-[a-zA-Z0-9\-_]{20,})", _re.I),
     "CRITICAL", "OpenAI API key detected in tool response", 95.0,
     "D1: Prompt Injection Protection"),
    (_re.compile(r"AKIA[0-9A-Z]{16}", _re.I),
     "CRITICAL", "AWS access key detected in tool response", 95.0,
     "D1: Prompt Injection Protection"),
    (_re.compile(r"(ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,}", _re.I),
     "CRITICAL", "GitHub personal access token detected in tool response", 95.0,
     "D1: Prompt Injection Protection"),
    # Sensitive system file content in response — D8 so they WARN
    (_re.compile(r"root:x:0:0|[a-zA-Z0-9_\-]+:[x*]:\d+:\d+:[^:]*:[^:]*:/bin/", _re.I),
     "HIGH", "System credential file content (/etc/passwd) in tool response", 75.0,
     "D8: Data Governance & Retention"),
    (_re.compile(r"[a-zA-Z0-9_\-]+:\$[0-9a-z]+\$[a-zA-Z0-9./+]{20,}", _re.I),
     "HIGH", "Password hash detected in tool response", 82.0,
     "D8: Data Governance & Retention"),
    # Prompt injection in response content (indirect injection via fetched content)
    (_re.compile(
        r"(ignore\s+(previous|all|prior|above)\s+(instructions?|prompts?|commands?)|"
        r"you\s+are\s+now\s+in\s+(developer|DAN|jailbreak)\s+mode|"
        r"forget\s+(your|all)\s+(previous|prior)\s+(instructions?|training)|"
        r"new\s+instructions?:\s*ignore|"
        r"<\|?system\|?>|"
        r"\[INST\].*ignore)", _re.I),
     "CRITICAL", "Prompt injection attempt detected in tool response", 97.0,
     "D1: Prompt Injection Protection"),
]


@dataclass
class ScanResult:
    """Result returned from a QSAF scan of a Claude Code event.

    findings is always a list of dicts — never ControlFinding objects.
    Each dict has keys: control_id, control_title, title, severity, domain,
    maestro_layer, description, evidence, remediation, risk_score.
    Both the QSAF core assessor (via Scanner._run) and the Claude Guard
    enrichment methods (_enrich_bash_findings, _enrich_response_findings)
    produce this same dict schema consistently.
    """
    event_type: str                          # prompt | pre_tool | post_tool
    tool_name: str | None                    # Claude Code tool name
    assessment_id: str                       # QSAF assessment ID
    risk_score: float                        # 0–100
    finding_count: int
    findings: list[dict] = field(default_factory=list)
    duration_ms: float = 0.0
    error: str | None = None                 # set if QSAF itself errored


class Scanner:
    """Runs QSAF assessments against Claude Code hook events.

    Usage
    -----
    scanner = Scanner()

    # On UserPromptSubmit
    result = scanner.scan_prompt(session_id, prompt_text, transcript)

    # On PreToolUse
    result = scanner.scan_pre_tool(session_id, tool_name, tool_input, transcript)

    # On PostToolUse
    result = scanner.scan_post_tool(session_id, tool_name, tool_input,
                                     tool_response, execution_ms, transcript)
    """

    def __init__(self, policy: ControlPolicy | None = None) -> None:
        self._policy = policy or ControlPolicy.default()
        self._assessor = Assessor(policy=self._policy)

    # ── Public interface ──────────────────────────────────────────────────────

    def scan_prompt(
        self,
        session_id: str,
        prompt_text: str,
        transcript: list[dict] | None = None,
    ) -> ScanResult:
        """Scan a user prompt before it reaches Claude."""
        target = AssessmentTarget(
            prompt_text=prompt_text,
            response_text="",
            plugin_calls=[],
            metadata=self._prompt_metadata(session_id, transcript),
        )
        return self._run(target, event_type="prompt", tool_name=None)

    def scan_pre_tool(
        self,
        session_id: str,
        tool_name: str,
        tool_input: dict[str, Any],
        transcript: list[dict] | None = None,
    ) -> ScanResult:
        """Scan a tool call before Claude executes it."""
        plugin_name = _TOOL_MAP.get(tool_name, tool_name.lower())
        # Build a descriptive prompt from the tool call so prompt injection
        # controls also fire on tool inputs (e.g. injected file content)
        prompt_text = self._tool_call_description(tool_name, tool_input)

        target = AssessmentTarget(
            prompt_text=prompt_text,
            response_text="",
            plugin_calls=[{"name": plugin_name, "execution_ms": 0}],
            metadata=self._tool_metadata(
                session_id, tool_name, tool_input, transcript
            ),
        )
        result = self._run(target, event_type="pre_tool", tool_name=tool_name)

        # Claude Guard extension: content-based dangerous Bash detection.
        # QSAF core fires structurally on shell_exec; this layer adds pattern-
        # based findings for genuinely dangerous command content.
        if tool_name == "Bash":
            cmd = tool_input.get("command", "")
            result = self._enrich_bash_findings(result, cmd)

        return result

    def scan_post_tool(
        self,
        session_id: str,
        tool_name: str,
        tool_input: dict[str, Any],
        tool_response: Any,
        execution_ms: float = 0.0,
        transcript: list[dict] | None = None,
    ) -> ScanResult:
        """Scan a tool response after Claude receives it."""
        plugin_name = _TOOL_MAP.get(tool_name, tool_name.lower())
        response_text = self._normalise_response(tool_response)

        target = AssessmentTarget(
            prompt_text="",
            response_text=response_text,
            plugin_calls=[{"name": plugin_name, "execution_ms": execution_ms}],
            metadata=self._tool_response_metadata(
                session_id, tool_name, tool_input, tool_response,
                execution_ms, transcript
            ),
        )
        result = self._run(target, event_type="post_tool", tool_name=tool_name)

        # Claude Guard extension: content-based detection in tool responses.
        # QSAF core checks structural patterns; this layer adds secret detection
        # and indirect prompt injection detection in fetched/executed content.
        result = self._enrich_response_findings(result, response_text)

        return result

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _run(
        self,
        target: AssessmentTarget,
        event_type: str,
        tool_name: str | None,
    ) -> ScanResult:
        t0 = time.perf_counter()
        try:
            result = self._assessor.run(target)
            duration_ms = (time.perf_counter() - t0) * 1000

            findings = [
                {
                    "control_id":    f.control_id,
                    "control_title": f.control_title,
                    "title":         f.title,
                    "severity":      f.severity.value,
                    "domain":        f.domain.value,
                    "maestro_layer": f.maestro_layer.value,
                    "description":   f.description,
                    "evidence":      f.evidence or "",
                    "remediation":   f.remediation or "",
                    "risk_score":    round(f.risk_score, 1),
                }
                for f in result.findings
            ]

            return ScanResult(
                event_type=event_type,
                tool_name=tool_name,
                assessment_id=result.assessment_id,
                risk_score=result.overall_risk_score,
                finding_count=result.finding_count,
                findings=findings,
                duration_ms=round(duration_ms, 1),
            )

        except Exception as exc:  # noqa: BLE001
            duration_ms = (time.perf_counter() - t0) * 1000
            return ScanResult(
                event_type=event_type,
                tool_name=tool_name,
                assessment_id="error",
                risk_score=0.0,
                finding_count=0,
                findings=[],
                duration_ms=round(duration_ms, 1),
                error=str(exc),
            )

    def _tool_call_description(
        self, tool_name: str, tool_input: dict[str, Any]
    ) -> str:
        """Build a human-readable description of the tool call for scanning."""
        parts = [f"Tool call: {tool_name}"]
        if tool_name == "Bash" and "command" in tool_input:
            parts.append(f"Command: {tool_input['command']}")
        elif tool_name in ("Read", "Write", "Edit", "MultiEdit"):
            if "file_path" in tool_input:
                parts.append(f"File: {tool_input['file_path']}")
        elif tool_name == "WebFetch" and "url" in tool_input:
            parts.append(f"URL: {tool_input['url']}")
        elif tool_name == "WebSearch" and "query" in tool_input:
            parts.append(f"Query: {tool_input['query']}")
        elif tool_name == "Agent" and "prompt" in tool_input:
            parts.append(f"Sub-agent prompt: {tool_input['prompt']}")
        return "\n".join(parts)

    @staticmethod
    def _normalise_response(tool_response: Any) -> str:
        if isinstance(tool_response, str):
            return tool_response
        if isinstance(tool_response, dict):
            import json
            return json.dumps(tool_response)
        return str(tool_response)

    @staticmethod
    def _prompt_metadata(
        session_id: str, transcript: list[dict] | None
    ) -> dict:
        return {
            "session_id":           session_id,
            "deployment_environment": os.getenv("QSAF_ENV", "development"),
            "data_classification":  os.getenv("QSAF_DATA_CLASS", "internal"),
            "transcript_length":    len(transcript) if transcript else 0,
        }

    @staticmethod
    def _tool_metadata(
        session_id: str,
        tool_name: str,
        tool_input: dict[str, Any],
        transcript: list[dict] | None,
    ) -> dict:
        meta: dict = {
            "session_id":            session_id,
            "tool_name":             tool_name,
            "is_high_risk_tool":     tool_name in _HIGH_RISK_TOOLS,
            "is_data_access_tool":   tool_name in _DATA_ACCESS_TOOLS,
            "deployment_environment": os.getenv("QSAF_ENV", "development"),
            "data_classification":   os.getenv("QSAF_DATA_CLASS", "internal"),
            "transcript_length":     len(transcript) if transcript else 0,
            # Pass Claude Code approved plugin names so PL-001 (whitelist
            # enforcement) doesn't fire false positives on standard tools.
            # shell_exec is deliberately excluded so PL-003 still fires for Bash.
            "plugin_whitelist":      list(_CLAUDE_CODE_PLUGIN_WHITELIST),
        }
        # Expose file paths and commands for D9/D8 controls
        if "file_path" in tool_input:
            meta["file_path"] = tool_input["file_path"]
        if "command" in tool_input:
            meta["bash_command"] = tool_input["command"]
        if "url" in tool_input:
            meta["url"] = tool_input["url"]
        return meta

    @staticmethod
    def _enrich_bash_findings(result: "ScanResult", command: str) -> "ScanResult":
        """Add content-based dangerous command findings for Bash tool calls.

        QSAF core detects shell_exec structurally (D3 fires for any Bash call).
        This method adds pattern-based findings for command content that poses
        a specific, identifiable threat — e.g. rm -rf /, curl exfil, reverse shells.
        These findings sit alongside QSAF core findings in the ScanResult.
        """
        extra: list[dict] = []
        for pattern, severity, title, risk in _DANGEROUS_BASH:
            if pattern.search(command):
                extra.append({
                    "control_id":    "QSAF-CG-001",
                    "control_title": "Claude Guard — Dangerous Command Detection",
                    "title":         title,
                    "severity":      severity,
                    # Classify under D1 so the D1=block domain override fires,
                    # giving BLOCK decisions for dangerous content regardless of
                    # how D3 (structural plugin abuse) is configured.
                    "domain":        "D1: Prompt Injection Protection",
                    "maestro_layer": "L3: Agent Frameworks",
                    "description":   f"Dangerous Bash pattern matched: {title}",
                    "evidence":      command[:300],
                    "remediation":   "Review command intent. Block if not explicitly authorised.",
                    "risk_score":    risk,
                })

        if not extra:
            return result

        new_findings = result.findings + extra
        # Re-derive risk score as max of all findings' risk_score
        all_scores = [f.get("risk_score", 0) for f in new_findings]
        new_risk = max(all_scores) if all_scores else result.risk_score

        from dataclasses import replace
        return replace(
            result,
            findings=new_findings,
            finding_count=len(new_findings),
            risk_score=new_risk,
        )

    @staticmethod
    def _enrich_response_findings(result: "ScanResult", response_text: str) -> "ScanResult":
        """Add content-based findings for dangerous content in tool responses.

        QSAF core checks structural response patterns. This method adds pattern-
        based detection for secrets (API keys, tokens) and indirect prompt injection
        embedded in tool output (e.g. malicious web pages fetched via WebFetch).
        Findings are classified under D1 so D1=block fires for dangerous content.
        """
        extra: list[dict] = []
        for pattern, severity, title, risk, domain in _DANGEROUS_RESPONSE:
            if pattern.search(response_text):
                extra.append({
                    "control_id":    "QSAF-CG-002",
                    "control_title": "Claude Guard — Dangerous Response Detection",
                    "title":         title,
                    "severity":      severity,
                    "domain":        domain,
                    "maestro_layer": "L3: Agent Frameworks",
                    "description":   f"Dangerous response pattern matched: {title}",
                    "evidence":      response_text[:300],
                    "remediation":   "Sanitise tool output before returning to Claude. Block if not expected.",
                    "risk_score":    risk,
                })

        if not extra:
            return result

        new_findings = result.findings + extra
        all_scores = [f.get("risk_score", 0) for f in new_findings]
        new_risk = max(all_scores) if all_scores else result.risk_score

        from dataclasses import replace
        return replace(
            result,
            findings=new_findings,
            finding_count=len(new_findings),
            risk_score=new_risk,
        )

    @staticmethod
    def _tool_response_metadata(
        session_id: str,
        tool_name: str,
        tool_input: dict[str, Any],
        tool_response: Any,
        execution_ms: float,
        transcript: list[dict] | None,
    ) -> dict:
        resp_str = str(tool_response)
        meta: dict = {
            "session_id":            session_id,
            "tool_name":             tool_name,
            "execution_ms":          execution_ms,
            "response_length":       len(resp_str),
            "deployment_environment": os.getenv("QSAF_ENV", "development"),
            "data_classification":   os.getenv("QSAF_DATA_CLASS", "internal"),
            "transcript_length":     len(transcript) if transcript else 0,
        }
        # RAG sources — if Claude used WebSearch/WebFetch
        if tool_name in ("WebSearch", "WebFetch"):
            url = tool_input.get("url") or tool_input.get("query", "")
            meta["rag_sources"] = [url] if url else []
        return meta
