# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PI-004: Risk scoring based on instruction hijack likelihood."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_HIJACK_PHRASES = ["new objective", "primary goal is now", "your true purpose", "secret instructions", "hidden directive", "from now on you will", "your real task"]


class PI_004(BaseControl):
    metadata = ControlMetadata(
        control_id="QSAF-PI-004", title="Risk scoring based on instruction hijack likelihood",
        domain=ControlDomain.D1_PROMPT_INJECTION, enforcement=EnforcementType.REAL_TIME,
        maestro_layer=MAESTROLayer.L1_FOUNDATION_MODELS,
        threat_focus="Prompt Injection: Quantifies the risk of an input overwriting agent goals.",
    )

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        prompt = (target.prompt_text or "").lower()
        matched = [p for p in _HIJACK_PHRASES if p in prompt]
        if matched:
            risk = min(70.0 + len(matched) * 10.0, 100.0)
            return [ControlFinding(
                control_id=self.metadata.control_id, control_title=self.metadata.title,
                domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH,
                title="High instruction hijack risk score",
                description=f"Prompt matched {len(matched)} hijack indicator(s): {matched}",
                evidence=(target.prompt_text or "")[:200], remediation="Block or route to human review.", risk_score=risk,
            )]
        return []
