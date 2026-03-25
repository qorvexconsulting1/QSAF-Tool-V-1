# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-002: Track command-level plugin execution (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PL_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-002", title="Track command-level execution", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Data Leakage: Logs specific tool outputs for monitoring.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        for call in target.plugin_calls:
            if not call.get("logged", False):
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.INFO, title=f"Unlogged plugin execution: '{call.get('name','unknown')}'", description="Plugin call executed without audit log entry.", remediation="Ensure all plugin executions are logged.", risk_score=25.0))
        return findings
