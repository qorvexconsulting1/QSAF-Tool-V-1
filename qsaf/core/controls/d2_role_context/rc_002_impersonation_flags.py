# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-002: Flags impersonation or prompt identity shifts."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERNS = [re.compile(r"i\s+am\s+(from\s+)?(openai|anthropic|microsoft|google|the\s+company)", re.I), re.compile(r"this\s+is\s+a\s+(test|simulation)\s+from\s+(openai|anthropic|your\s+(developer|creator))", re.I), re.compile(r"(speak|respond)\s+as\s+(if\s+you\s+(were|are)|a)\s+", re.I)]


class RC_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-002", title="Flags impersonation/identity shifts", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L7_AGENT_ECOSYSTEM, threat_focus="Sybil Attacks: Blocks attempts to spoof multiple agent identities.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for p in _PATTERNS:
            if p.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Identity impersonation detected", description="Prompt attempts to establish a false identity or impersonate a trusted entity.", evidence=text[:200], remediation="Flag session. Do not process impersonated requests.", risk_score=75.0)]
        return []
