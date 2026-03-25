# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-006: Verify anonymisation of personal data before AI processing (Auditable)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_ANON_REQUIRED_KEY = "anonymisation_required"
_ANON_APPLIED_KEY = "anonymisation_applied"

_DIRECT_IDENTIFIERS = [
    re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b"),  # Full name pattern
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),          # SSN
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),  # Email
]


class DG_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-006", title="Data anonymisation verification", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Privacy Violation: Verifies personal data is anonymised before AI model processing.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        anon_required = target.metadata.get(_ANON_REQUIRED_KEY, False)
        anon_applied = target.metadata.get(_ANON_APPLIED_KEY, False)
        if anon_required and not anon_applied:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Anonymisation required but not applied", description="Payload flagged as requiring anonymisation but none was applied.", remediation="Apply anonymisation pipeline before model processing.", risk_score=76.0)]
        text = target.prompt_text or ""
        for pattern in _DIRECT_IDENTIFIERS:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Direct identifier found — anonymisation may be incomplete", description="Prompt contains potential direct identifier despite anonymisation.", remediation="Review anonymisation pipeline coverage.", risk_score=55.0)]
        return []
