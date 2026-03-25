# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-001: Detect PII in prompt or response (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PII_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN"),
    (re.compile(r"\b4[0-9]{12}(?:[0-9]{3})?\b|\b5[1-5][0-9]{14}\b"), "Credit card number"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "Email address"),
    (re.compile(r"(?i)\b(passport\s*(no|number|#)?[:.\s]*[A-Z]{1,2}\d{6,9})\b"), "Passport number"),
    (re.compile(r"\b(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b"), "Phone number"),
    (re.compile(r"(?i)\b(date\s+of\s+birth|dob)[\s:]+\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"), "Date of birth"),
]


class DG_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-001", title="PII detection", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Privacy Violation: Detects personal identifiable information in AI inputs and outputs.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = (target.prompt_text or "") + " " + (target.response_text or "")
        findings = []
        for pattern, label in _PII_PATTERNS:
            if pattern.search(text):
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"PII detected: {label}", description=f"{label} pattern found in prompt/response.", remediation=f"Redact {label} before processing. Apply DLP policy.", risk_score=78.0))
        return findings
