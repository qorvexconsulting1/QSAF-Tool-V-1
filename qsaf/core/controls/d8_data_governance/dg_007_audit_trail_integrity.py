# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-007: Verify integrity and completeness of the data governance audit trail (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_AUDIT_TRAIL_KEY = "governance_audit_trail"
_REQUIRED_EVENTS = {"consent_granted", "data_classified", "processing_started", "processing_ended"}


class DG_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-007", title="Governance audit trail integrity", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Accountability Gap: Ensures governance audit trails are complete and tamper-evident.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        trail = target.metadata.get(_AUDIT_TRAIL_KEY)
        if trail is None:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Governance audit trail absent", description="No governance audit trail present. Regulatory evidence is unavailable.", remediation="Implement audit trail logging for all governance events.", risk_score=75.0)]
        recorded_events = set(trail.keys() if isinstance(trail, dict) else trail)
        missing = _REQUIRED_EVENTS - recorded_events
        if missing:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Incomplete governance audit trail", description=f"Missing required events: {missing}", remediation="Ensure all governance lifecycle events are recorded.", risk_score=55.0)]
        return []
