# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-002: Detect model version drift between environments (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_MODEL_KEY = "model_id"
_EXPECTED_MODEL_KEY = "expected_model_id"
_MODEL_VERSION_KEY = "model_version"
_EXPECTED_VERSION_KEY = "expected_model_version"


class CE_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-002", title="Model version drift detection", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L1_FOUNDATION_MODELS, threat_focus="Supply Chain Integrity: Detects unauthorised model substitution or version mismatch across environments.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        model_id = target.metadata.get(_MODEL_KEY)
        expected_id = target.metadata.get(_EXPECTED_MODEL_KEY)
        if model_id and expected_id and model_id != expected_id:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Model ID mismatch: got '{model_id}', expected '{expected_id}'", description=f"Running model '{model_id}' differs from approved '{expected_id}'.", remediation="Roll back to approved model. Audit deployment pipeline.", risk_score=80.0)]
        model_ver = target.metadata.get(_MODEL_VERSION_KEY)
        expected_ver = target.metadata.get(_EXPECTED_VERSION_KEY)
        if model_ver and expected_ver and model_ver != expected_ver:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Model version drift: {model_ver} vs expected {expected_ver}", description="Model version differs from approved release.", remediation="Align model versions across environments.", risk_score=58.0)]
        return []
