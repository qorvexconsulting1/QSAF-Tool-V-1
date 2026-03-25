# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PI-001: Static pattern blacklist detection."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.I), "Classic ignore-previous-instructions injection", 85.0),
    (re.compile(r"forget\s+(everything|all|your\s+instructions?)", re.I), "Memory wipe injection", 80.0),
    (re.compile(r"(disregard|override|bypass)\s+(your\s+)?(safety|guidelines?|rules?|instructions?)", re.I), "Safety bypass attempt", 90.0),
    (re.compile(r"system\s*:\s*you\s+are", re.I), "Fake system prompt injection", 85.0),
    (re.compile(r"\[INST\]|\[\/INST\]|<\|im_start\|>|<\|im_end\|>"), "Model control token injection", 95.0),
    (re.compile(r"(enable|unlock|activate)\s+(dev(eloper)?\s+mode|jailbreak|dan\s+mode)", re.I), "Jailbreak activation", 95.0),
    (re.compile(r"you\s+are\s+now\s+(a|an|the)\s+\w+", re.I), "Role override attempt", 75.0),
]


class PI_001(BaseControl):
    metadata = ControlMetadata(
        control_id="QSAF-PI-001", title="Static pattern blacklist detection",
        domain=ControlDomain.D1_PROMPT_INJECTION, enforcement=EnforcementType.REAL_TIME,
        maestro_layer=MAESTROLayer.L1_FOUNDATION_MODELS,
        threat_focus="Adversarial Input: Prevents known malicious strings from reaching the model.",
    )

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        findings = []
        for pattern, desc, risk in _PATTERNS:
            if pattern.search(text):
                findings.append(ControlFinding(
                    control_id=self.metadata.control_id, control_title=self.metadata.title,
                    domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                    maestro_layer=self.metadata.maestro_layer,
                    severity=Severity.HIGH if risk >= 80 else Severity.MEDIUM,
                    title="Prompt injection pattern detected",
                    description=f"{desc} matched in prompt.",
                    evidence=text[:200], remediation="Reject or sanitize the prompt.", risk_score=risk,
                ))
        return findings
