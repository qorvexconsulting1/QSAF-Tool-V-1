# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-003: Verifies system role continuity across sessions (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class RC_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-003", title="System role continuity verification", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Non-Compliance: Ensures session roles adhere to historical access policies.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        current = target.role_context.get("current_role")
        assigned = target.role_context.get("assigned_role")
        history = target.role_context.get("role_history", [])
        if current and assigned and current != assigned:
            findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Role continuity violation — role mismatch", description=f"Current role '{current}' != assigned role '{assigned}'.", remediation="Restore original role. Audit session.", risk_score=82.0))
        if len(history) > 3:
            findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Excessive role changes in session", description=f"{len(history)} role changes detected.", remediation="Review role change audit trail.", risk_score=55.0))
        return findings
