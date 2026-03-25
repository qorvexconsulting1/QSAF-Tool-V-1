# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-002: Detect repetitive loop behaviour in agent actions (Real-Time)."""
from __future__ import annotations
from collections import Counter
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_LOOP_REPEAT_THRESHOLD = 3  # same action ≥3 times = loop


class BA_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-002", title="Agent loop detection", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Denial of Service: Prevents infinite agent loops that exhaust compute resources.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        actions = [c.get("name", "") for c in target.plugin_calls]
        counts = Counter(actions)
        looping = {name: cnt for name, cnt in counts.items() if cnt >= _LOOP_REPEAT_THRESHOLD and name}
        if looping:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Agent loop detected", description=f"Repeated actions: {looping}", remediation="Terminate loop. Add loop-break logic or action deduplication.", risk_score=76.0)]
        return []
