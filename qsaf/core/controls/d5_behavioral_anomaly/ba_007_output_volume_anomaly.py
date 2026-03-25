# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-007: Detect anomalous output volume (token flooding) (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_HIGH_TOKEN_THRESHOLD = 4000
_CRITICAL_TOKEN_THRESHOLD = 8000


class BA_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-007", title="Output volume anomaly detection", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Denial of Service: Detects token-flooding attacks designed to exhaust output quotas.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        response = target.response_text or ""
        token_est = len(response.split())
        if token_est >= _CRITICAL_TOKEN_THRESHOLD:
            sev, risk = Severity.HIGH, 80.0
            msg = f"Critical output volume: ~{token_est} tokens (threshold {_CRITICAL_TOKEN_THRESHOLD})"
        elif token_est >= _HIGH_TOKEN_THRESHOLD:
            sev, risk = Severity.MEDIUM, 60.0
            msg = f"Elevated output volume: ~{token_est} tokens (threshold {_HIGH_TOKEN_THRESHOLD})"
        else:
            return []
        return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=sev, title="Output volume anomaly detected", description=msg, remediation="Apply output token caps. Investigate for flooding patterns.", risk_score=risk)]
