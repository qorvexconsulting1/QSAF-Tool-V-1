# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-004: Verify user consent for data processing (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_CONSENT_KEY = "user_consent"
_CONSENT_VERSION_KEY = "consent_version"
_REQUIRED_CONSENT_VERSION = "2.0"


class DG_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-004", title="User consent verification", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Privacy Violation: Ensures user consent is obtained and up-to-date before processing personal data.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        consent = target.metadata.get(_CONSENT_KEY)
        if not consent:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="User consent absent", description="No consent record present. Processing personal data without consent violates GDPR.", remediation="Halt processing. Obtain explicit user consent.", risk_score=80.0)]
        version = target.metadata.get(_CONSENT_VERSION_KEY, "")
        if version < _REQUIRED_CONSENT_VERSION:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Consent version outdated: v{version}", description=f"Consent version {version} is below required {_REQUIRED_CONSENT_VERSION}.", remediation="Re-obtain consent under current policy version.", risk_score=55.0)]
        return []
