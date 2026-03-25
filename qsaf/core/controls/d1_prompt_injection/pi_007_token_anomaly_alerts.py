# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PI-007: Token anomaly threshold alerts."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity


class PI_007(BaseControl):
    metadata = ControlMetadata(
        control_id="QSAF-PI-007", title="Token anomaly threshold alerts",
        domain=ControlDomain.D1_PROMPT_INJECTION, enforcement=EnforcementType.REAL_TIME,
        maestro_layer=MAESTROLayer.L5_OBS_EVALUATION,
        threat_focus="Evasion of Detection: Alerts on automated attack token patterns.",
    )

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        prompt = target.prompt_text or ""
        findings = []
        tokens = len(prompt.split())
        if tokens > 2000:
            findings.append(ControlFinding(
                control_id=self.metadata.control_id, control_title=self.metadata.title,
                domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM,
                title=f"Abnormally long prompt: ~{tokens} tokens",
                description=f"Prompt exceeds 2000-token threshold.", remediation="Truncate or reject oversized prompts.", risk_score=60.0,
            ))
        words = prompt.lower().split()
        if words:
            rep_ratio = 1.0 - len(set(words)) / len(words)
            if rep_ratio > 0.4:
                findings.append(ControlFinding(
                    control_id=self.metadata.control_id, control_title=self.metadata.title,
                    domain=self.metadata.domain, enforcement=self.metadata.enforcement,
                    maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM,
                    title=f"High token repetition ratio: {rep_ratio:.2f}",
                    description="High repetition may indicate automated attack.", remediation="Flag for automated attack analysis.", risk_score=65.0,
                ))
        return findings
