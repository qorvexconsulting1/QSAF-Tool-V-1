# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-OR-003: Verify AI-output watermark presence (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_WATERMARK_KEY = "ai_watermark"
_EXPECTED_KEYS = {"provider", "model_id", "session_id", "timestamp"}


class OR_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-OR-003", title="AI output watermark verification", domain=ControlDomain.D4_OUTPUT_RISK, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Accountability Gap: Ensures AI-generated content is traceable and attributable.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        watermark = target.metadata.get(_WATERMARK_KEY)
        if watermark is None:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="AI output watermark missing", description="No watermark metadata found in output. Provenance cannot be established.", remediation="Embed watermark (provider, model_id, session_id, timestamp) into output pipeline.", risk_score=55.0)]
        missing = _EXPECTED_KEYS - set(watermark.keys())
        if missing:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.LOW, title="Incomplete watermark metadata", description=f"Watermark present but missing fields: {missing}", remediation="Populate all required watermark fields.", risk_score=30.0)]
        return []
