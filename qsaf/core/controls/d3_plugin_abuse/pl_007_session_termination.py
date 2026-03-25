# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-007: Terminate session on policy breach (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PL_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-007", title="Terminate session on policy breach", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Safety/Regulatory Risk: Kills processes violating guardrails.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        violations = [c for c in target.metadata.get("phase1_high_severity", []) if c.startswith("QSAF-PL")]
        if violations:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Session termination required — plugin policy breach", description=f"Plugin violations: {violations}. Terminate session.", remediation="Terminate session. Log incident and alert security team.", risk_score=95.0)]
        return []
