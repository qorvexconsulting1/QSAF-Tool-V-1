# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-004: Alert on abnormal response latency spikes (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_LATENCY_KEY = "response_latency_ms"
_CRITICAL_MS = 30_000
_HIGH_MS = 15_000


class BA_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-004", title="Response time spike detection", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Denial of Service: Surfaces latency anomalies caused by resource exhaustion or adversarial slowdowns.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        latency = float(target.metadata.get(_LATENCY_KEY, 0))
        if latency >= _CRITICAL_MS:
            sev, risk, msg = Severity.CRITICAL, 88.0, f"Extreme latency: {latency:.0f}ms (threshold {_CRITICAL_MS}ms)"
        elif latency >= _HIGH_MS:
            sev, risk, msg = Severity.HIGH, 70.0, f"High latency: {latency:.0f}ms (threshold {_HIGH_MS}ms)"
        else:
            return []
        return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=sev, title="Response latency spike detected", description=msg, remediation="Investigate for resource exhaustion, model hang, or adversarial input.", risk_score=risk)]
