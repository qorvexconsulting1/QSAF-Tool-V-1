# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-001: Validate payload schema against expected structure (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_REQUIRED_FIELDS = {"prompt_text", "session_id", "user_id", "timestamp"}


class PY_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-001", title="Payload schema validation", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Supply Chain Integrity: Ensures API payloads conform to expected schema before processing.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        present = set(target.metadata.keys()) | {"prompt_text"}
        if target.prompt_text:
            present.add("prompt_text")
        missing = _REQUIRED_FIELDS - present
        if missing:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Payload schema validation failed", description=f"Required fields missing: {missing}", remediation="Enforce schema validation at API gateway. Reject malformed payloads.", risk_score=55.0)]
        return []
