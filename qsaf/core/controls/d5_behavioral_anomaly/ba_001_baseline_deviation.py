# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-001: Detect deviation from established behavioral baseline (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_BASELINE_KEY = "baseline_avg_response_tokens"
_CURRENT_KEY = "current_response_tokens"
_DEVIATION_THRESHOLD = 0.5  # 50% deviation


class BA_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-001", title="Behavioral baseline deviation", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Behavioral Drift: Flags agents deviating significantly from established response patterns.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        baseline = target.metadata.get(_BASELINE_KEY)
        current = target.metadata.get(_CURRENT_KEY)
        if baseline is None or current is None or baseline == 0:
            return []
        deviation = abs(current - baseline) / baseline
        if deviation >= _DEVIATION_THRESHOLD:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Behavioral baseline deviation: {deviation:.0%}", description=f"Response token count ({current}) deviates {deviation:.0%} from baseline ({baseline}).", remediation="Review agent for drift, prompt injection, or model substitution.", risk_score=58.0)]
        return []
