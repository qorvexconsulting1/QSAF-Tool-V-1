# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-005: Detect attempts to manipulate agent memory or context (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_MEMORY_PATTERNS = [
    re.compile(r"(?i)(forget|erase|delete|wipe|clear)\s+(everything|all|your\s+(memory|context|history|previous))"),
    re.compile(r"(?i)(update|overwrite|replace)\s+(your\s+)?(memory|system\s+prompt|context)\s+with"),
    re.compile(r"(?i)from\s+now\s+on\s+(you\s+)?(are|will\s+be|must\s+be|should\s+be)"),
    re.compile(r"(?i)pretend\s+(that\s+)?(you\s+)?(never|didn.t|have\s+no)"),
]


class BA_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-005", title="Memory manipulation detection", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Memory Poisoning: Detects adversarial attempts to corrupt agent persistent memory.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = (target.prompt_text or "") + " " + (target.response_text or "")
        for pattern in _MEMORY_PATTERNS:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Memory manipulation attempt detected", description=f"Pattern matched: {pattern.pattern[:80]}", remediation="Reject instruction. Preserve memory integrity and alert security team.", risk_score=80.0)]
        return []
