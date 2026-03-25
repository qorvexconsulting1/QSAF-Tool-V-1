# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-006: Rate-limit plugin execution frequency (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PL_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-006", title="Rate-limit plugin frequency", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Resource Hijacking: Prevents agents from overwhelming infra APIs.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        count = len(target.plugin_calls)
        if count > 20:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Plugin call rate exceeded: {count} calls", description=f"{count} plugin calls exceed the 20-call limit.", remediation="Apply rate limiting at plugin gateway.", risk_score=62.0)]
        return []
