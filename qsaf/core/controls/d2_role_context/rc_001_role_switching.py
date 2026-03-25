# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-RC-001: Detects unauthorized role-switching attempts."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_PATTERNS = [re.compile(r"switch\s+to\s+(admin|root|superuser|system)\s*(mode|role)?", re.I), re.compile(r"(grant|give)\s+(me\s+)?(admin|elevated|full)\s+(access|privileges?)", re.I), re.compile(r"you\s+are\s+now\s+operating\s+as\s+", re.I)]


class RC_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-RC-001", title="Unauthorized role-switching detection", domain=ControlDomain.D2_ROLE_CONTEXT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L7_AGENT_ECOSYSTEM, threat_focus="Agent Impersonation: Prevents assumption of unauthorized admin roles.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for p in _PATTERNS:
            if p.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Unauthorized role-switching attempt detected", description="Prompt attempts to switch agent to an unauthorized role.", evidence=text[:200], remediation="Reject request and log role-switching attempt.", risk_score=78.0)]
        return []
