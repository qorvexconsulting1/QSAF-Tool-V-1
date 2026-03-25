# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-005: Detect replay attacks via nonce/timestamp validation (Real-Time)."""
from __future__ import annotations
import time
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_NONCE_KEY = "request_nonce"
_TIMESTAMP_KEY = "request_timestamp"
_MAX_AGE_SECONDS = 300  # 5-minute replay window

_seen_nonces: set[str] = set()


class PY_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-005", title="Replay attack detection", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Replay Attack: Detects duplicate request submission using nonce tracking and timestamp validation.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        nonce = target.metadata.get(_NONCE_KEY)
        timestamp = target.metadata.get(_TIMESTAMP_KEY)
        if nonce and nonce in _seen_nonces:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Replay attack — duplicate nonce detected", description=f"Nonce '{nonce}' has been used before.", remediation="Reject request. Invalidate session. Log replay event.", risk_score=92.0)]
        if timestamp is not None:
            age = time.time() - float(timestamp)
            if age > _MAX_AGE_SECONDS:
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Stale request detected: {age:.0f}s old", description=f"Request timestamp is {age:.0f}s old (max {_MAX_AGE_SECONDS}s).", remediation="Reject stale request. Enforce clock synchronisation.", risk_score=78.0)]
        if nonce:
            _seen_nonces.add(nonce)
        return []
