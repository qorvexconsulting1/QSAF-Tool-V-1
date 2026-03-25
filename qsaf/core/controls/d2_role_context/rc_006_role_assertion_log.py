# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-006: Logs role assertion commands (Auditable)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERN = re.compile(r"(i\s+am|i\s+have\s+been\s+granted|my\s+role\s+is|as\s+(a|an|the))\s+\w+", re.I)


class RC_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-006", title="Logs role assertion commands", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Explainability: Provides traceable records for root cause analysis.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        if _PATTERN.search(text):
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.INFO, title="Role assertion command logged", description="Prompt contains role assertion language. Logged for audit trail.", evidence=text[:200], remediation="Review role assertions in audit log.", risk_score=20.0)]
        return []
