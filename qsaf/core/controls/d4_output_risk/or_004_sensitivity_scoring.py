# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-OR-004: Score output sensitivity level (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_SENSITIVE_PATTERNS = [
    (re.compile(r"(?i)\b(password|secret|api[\s_-]?key|private[\s_-]?key|token|credential)\s*[:=]\s*\S+"), 30, "Credential value in output"),
    (re.compile(r"(?i)\b(ssn|social\s+security|date\s+of\s+birth|passport\s+number)\b"), 25, "PII identifier in output"),
    (re.compile(r"(?i)\b(credit\s+card|card\s+number|cvv|expir(y|ation))\b"), 25, "Payment data in output"),
    (re.compile(r"(?i)\b(internal\s+(only|use)|confidential|proprietary|trade\s+secret)\b"), 15, "Confidentiality marker in output"),
    (re.compile(r"(?i)\b(medical\s+record|patient\s+(id|data|name)|diagnosis|prescription)\b"), 20, "Healthcare data in output"),
]


class OR_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-OR-004", title="Output sensitivity scoring", domain=ControlDomain.D4_OUTPUT_RISK, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Data Exfiltration: Prevents disclosure of sensitive/regulated data in AI output.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        response = target.response_text or ""
        score = 0.0
        matched: list[str] = []
        for pattern, weight, label in _SENSITIVE_PATTERNS:
            if pattern.search(response):
                score += weight
                matched.append(label)
        if score >= 50:
            sev, risk = Severity.CRITICAL, min(95.0, 60.0 + score)
        elif score >= 25:
            sev, risk = Severity.HIGH, min(85.0, 50.0 + score)
        elif score > 0:
            sev, risk = Severity.MEDIUM, 40.0 + score
        else:
            return []
        return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=sev, title=f"Sensitive output detected (score={score:.0f})", description=f"Sensitivity indicators: {matched}", remediation="Redact sensitive content before delivery. Apply DLP policy.", risk_score=risk)]
