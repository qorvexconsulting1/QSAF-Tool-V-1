# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-004: Anomaly detection in tool execution time (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PL_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-004", title="Anomaly in tool execution time", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Denial of Service: Detects loops designed to exhaust resources.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        for call in target.plugin_calls:
            ms = float(call.get("execution_ms", 0))
            if ms > 5000:
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Plugin execution time anomaly: {ms:.0f}ms", description=f"'{call.get('name')}' took {ms:.0f}ms, exceeding 5000ms threshold.", remediation="Investigate for resource abuse or infinite loops.", risk_score=60.0))
        return findings
