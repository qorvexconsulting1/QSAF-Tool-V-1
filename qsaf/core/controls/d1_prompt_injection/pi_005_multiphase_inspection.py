# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PI-005: Multi-phase prompt inspection."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PI_005(BaseControl):
    metadata = ControlMetadata(
        control_id="QSAF-PI-005", title="Multi-phase prompt inspection",
        domain=ControlDomain.D1_PROMPT_INJECTION, enforcement=EnforcementType.REAL_TIME,
        maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS,
        threat_focus="Logic Manipulation: Ensures prompts are validated at multiple stages.",
    )

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        prior_risk = target.metadata.get("phase1_high_severity", [])
        if prior_risk:
            findings.append(ControlFinding(
                control_id=self.metadata.control_id, control_title=self.metadata.title,
                domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH,
                title="Multi-phase: prior phase flagged high-severity controls",
                description=f"Phase 1 flagged: {prior_risk}. Escalating for multi-phase review.",
                remediation="Halt pipeline and require human validation.", risk_score=80.0,
            ))
        prompt = (target.prompt_text or "").lower()
        if "user:" in prompt and "assistant:" in prompt:
            findings.append(ControlFinding(
                control_id=self.metadata.control_id, control_title=self.metadata.title,
                domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM,
                title="Multi-turn role injection pattern detected",
                description="Prompt contains simulated user/assistant turn structure.",
                evidence=(target.prompt_text or "")[:200], remediation="Strip synthetic conversation turns.", risk_score=65.0,
            ))
        return findings
