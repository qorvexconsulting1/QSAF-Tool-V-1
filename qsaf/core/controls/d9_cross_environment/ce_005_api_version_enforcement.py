# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-005: Enforce approved API version usage (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_API_VERSION_KEY = "api_version"
_SUPPORTED_VERSIONS = {"v1", "v2", "v2.1"}
_DEPRECATED_VERSIONS = {"v0", "v0.9", "beta"}


class CE_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-005", title="API version enforcement", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Supply Chain Integrity: Prevents use of deprecated or unsupported API versions with known vulnerabilities.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        version = (target.metadata.get(_API_VERSION_KEY) or "").lower()
        if not version:
            return []
        if version in _DEPRECATED_VERSIONS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Deprecated API version in use: {version}", description=f"API version '{version}' is deprecated and may have unpatched vulnerabilities.", remediation=f"Upgrade to supported version: {_SUPPORTED_VERSIONS}", risk_score=72.0)]
        if version not in _SUPPORTED_VERSIONS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Unsupported API version: {version}", description=f"API version '{version}' is not in approved list: {_SUPPORTED_VERSIONS}", remediation="Use an approved API version.", risk_score=52.0)]
        return []
