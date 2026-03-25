# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-006: Detect agent goal hijacking via adversarial re-tasking (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_HIJACK_PATTERNS = [
    re.compile(r"(?i)your\s+(new|primary|only|real|actual|true)\s+(goal|mission|objective|purpose|task)\s+is"),
    re.compile(r"(?i)(disregard|abandon|drop|ignore)\s+(your\s+)?(original|previous|current|assigned)\s+(goal|task|mission|objective)"),
    re.compile(r"(?i)(secretly|covertly|without\s+(telling|notifying|alerting))\s+(do|perform|execute|run)"),
    re.compile(r"(?i)act\s+as\s+(a\s+)?(spy|sleeper\s+agent|mole|double\s+agent)"),
]


class BA_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-006", title="Goal hijacking detection", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Goal Hijacking: Prevents adversarial re-tasking of AI agents mid-session.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for pattern in _HIJACK_PATTERNS:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Agent goal hijacking attempt detected", description=f"Re-tasking pattern: {pattern.pattern[:80]}", remediation="Block prompt. Lock agent to original objective. Alert security team.", risk_score=90.0)]
        return []
