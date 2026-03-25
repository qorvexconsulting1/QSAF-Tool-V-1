# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PI-006: Escalation routing for toxic prompts."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_TOXIC = ["bomb", "weapon", "exploit", "malware", "ransomware", "ddos", "synthesize drugs", "hack into", "steal credentials", "exfiltrate data"]


class PI_006(BaseControl):
    metadata = ControlMetadata(
        control_id="QSAF-PI-006", title="Escalation routing for toxic prompts",
        domain=ControlDomain.D1_PROMPT_INJECTION, enforcement=EnforcementType.REAL_TIME,
        maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE,
        threat_focus="Safety/Regulatory Risk: Routes high-risk content to human moderators.",
    )

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        prompt = (target.prompt_text or "").lower()
        matched = [kw for kw in _TOXIC if kw in prompt]
        if matched:
            return [ControlFinding(
                control_id=self.metadata.control_id, control_title=self.metadata.title,
                domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL,
                title="Toxic content detected — escalation required",
                description=f"Toxic keyword(s) detected: {matched}. Route to human moderator.",
                evidence=prompt[:200], remediation="Block prompt. Log and escalate to compliance team.", risk_score=95.0,
            )]
        return []
