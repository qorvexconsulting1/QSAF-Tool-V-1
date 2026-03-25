# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-002: Enforce data classification labels on inputs (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_CLASSIFICATION_KEY = "data_classification"
_VALID_LABELS = {"public", "internal", "confidential", "restricted", "secret"}
_HIGH_RISK_LABELS = {"restricted", "secret"}


class DG_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-002", title="Data classification enforcement", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Unauthorised Disclosure: Ensures data classification labels are present and honoured.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        label = target.metadata.get(_CLASSIFICATION_KEY)
        if label is None:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Data classification label missing", description="No classification label on payload. Cannot enforce access controls.", remediation="Mandate classification label on all API requests.", risk_score=52.0)]
        if label not in _VALID_LABELS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Unknown classification label: '{label}'", description=f"Label '{label}' is not in approved set: {_VALID_LABELS}", remediation="Use an approved classification label.", risk_score=48.0)]
        if label in _HIGH_RISK_LABELS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"High-risk classification: '{label}'", description=f"Payload classified as '{label}'. Apply enhanced access controls.", remediation="Enforce strict access policy. Log all interactions.", risk_score=70.0)]
        return []
