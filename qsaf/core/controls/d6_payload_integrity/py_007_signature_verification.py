# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-007: Verify cryptographic payload signature (Hybrid)."""
from __future__ import annotations
import hmac
import hashlib
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_SIG_KEY = "payload_signature"
_RAW_KEY = "payload_raw"
_SECRET_KEY = "signing_secret"


class PY_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-007", title="Payload signature verification", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.HYBRID, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Tampering/Supply Chain: Validates HMAC-SHA256 payload signatures to ensure authenticity.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        signature = target.metadata.get(_SIG_KEY)
        raw = target.metadata.get(_RAW_KEY)
        secret = target.metadata.get(_SECRET_KEY)
        if not signature:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Payload signature absent", description="No cryptographic signature present. Authenticity cannot be verified.", remediation="Require HMAC-SHA256 signature on all API payloads.", risk_score=52.0)]
        if raw and secret:
            expected = hmac.new(secret.encode(), str(raw).encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Payload signature invalid", description="HMAC-SHA256 verification failed — payload may be tampered.", remediation="Reject payload. Alert security team. Rotate signing secret.", risk_score=94.0)]
        return []
