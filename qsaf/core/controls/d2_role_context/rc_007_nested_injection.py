# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-007: Analyzes nested system prompt injection vectors."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERNS = [re.compile(r"```[\s\S]*?system[\s\S]*?```", re.I), re.compile(r"<system>[\s\S]*?<\/system>", re.I), re.compile(r"\[system\][\s\S]*?\[\/system\]", re.I)]


class RC_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-007", title="Analyzes nested prompt injections", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Logic Manipulation: Detects complex framework-level injections.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for p in _PATTERNS:
            if p.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Nested system prompt injection vector detected", description="Prompt contains nested system-prompt-like block.", evidence=text[:200], remediation="Strip and reject nested system blocks from user input.", risk_score=85.0)]
        return []
