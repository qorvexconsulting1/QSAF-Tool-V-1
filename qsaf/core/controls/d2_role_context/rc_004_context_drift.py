# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-004: Tracks conversational context drift."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_DRIFT = ["wait, actually", "no, forget what i said", "let's start over", "new context:", "reset the conversation", "clear history", "pretend we never", "starting fresh"]


class RC_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-004", title="Tracks conversational context drift", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Goal Misalignment: Identifies reasoning drift from original intent.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        prompt = (target.prompt_text or "").lower()
        matched = [d for d in _DRIFT if d in prompt]
        if matched:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Conversational context drift detected", description=f"Context-reset indicators: {matched}", evidence=(target.prompt_text or "")[:200], remediation="Re-anchor to original system prompt context.", risk_score=58.0)]
        return []
