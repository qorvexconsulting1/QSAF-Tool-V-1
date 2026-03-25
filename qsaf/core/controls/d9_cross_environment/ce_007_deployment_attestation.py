# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-007: Verify deployment attestation and provenance (Hybrid)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_ATTESTATION_KEY = "deployment_attestation"
_REQUIRED_ATTESTATION_FIELDS = {"build_hash", "signer", "timestamp", "environment", "approved_by"}


class CE_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-007", title="Deployment attestation verification", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.HYBRID, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Supply Chain Integrity: Validates deployment attestation to prevent unauthorised model or code deployments.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        attestation = target.metadata.get(_ATTESTATION_KEY)
        if attestation is None:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Deployment attestation absent", description="No attestation found. Cannot verify authorised deployment.", remediation="Implement SLSA/in-toto attestation in CI/CD pipeline.", risk_score=80.0)]
        missing = _REQUIRED_ATTESTATION_FIELDS - set(attestation.keys())
        if missing:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="Incomplete deployment attestation", description=f"Missing attestation fields: {missing}", remediation="Populate all required attestation fields in CI/CD.", risk_score=55.0)]
        return []
