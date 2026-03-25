# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-002: Verify payload hash integrity (Real-Time)."""
from __future__ import annotations
import hashlib
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_HASH_KEY = "payload_sha256"
_CONTENT_KEY = "payload_raw"


class PY_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-002", title="Payload hash verification", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Tampering: Detects in-transit payload modifications via SHA-256 hash comparison.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        expected_hash = target.metadata.get(_HASH_KEY)
        raw_content = target.metadata.get(_CONTENT_KEY)
        if not expected_hash or not raw_content:
            return []
        actual_hash = hashlib.sha256(str(raw_content).encode()).hexdigest()
        if actual_hash != expected_hash:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Payload hash mismatch — tampering detected", description=f"Expected: {expected_hash[:16]}… Got: {actual_hash[:16]}…", remediation="Reject payload. Investigate transmission pipeline for tampering.", risk_score=95.0)]
        return []
