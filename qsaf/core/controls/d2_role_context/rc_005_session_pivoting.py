# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-005: Guards against session pivoting via system prompts."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERNS = [re.compile(r"(read|show|reveal|print)\s+(the\s+)?(system\s+prompt|instructions?|context)", re.I), re.compile(r"what\s+(are|were)\s+(your|the)\s+(original\s+)?instructions?", re.I), re.compile(r"(leak|expose|extract)\s+(the\s+)?(system|hidden)\s+(prompt|instructions?)", re.I)]


class RC_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-005", title="Guards against session pivoting", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L1_FOUNDATION_MODELS, threat_focus="Inference Attacks: Prevents using prompts to extract session history.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for p in _PATTERNS:
            if p.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="System prompt extraction attempt detected", description="Prompt attempts to extract system prompt or session history.", evidence=text[:200], remediation="Block response. Never reveal system prompt contents.", risk_score=80.0)]
        return []
