# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-001: Enforce environment boundary — prevent prod data in non-prod (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_ENV_KEY = "deployment_environment"
_DATA_CLASS_KEY = "data_classification"
_PROD_ENVS = {"production", "prod"}
_NONPROD_ENVS = {"development", "dev", "staging", "test", "qa", "sandbox"}
_PROD_ONLY_LABELS = {"restricted", "secret", "confidential"}


class CE_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-001", title="Environment boundary enforcement", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Data Exfiltration: Prevents production-classified data from flowing into non-production environments.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        env = (target.metadata.get(_ENV_KEY) or "").lower()
        label = (target.metadata.get(_DATA_CLASS_KEY) or "").lower()
        if env in _NONPROD_ENVS and label in _PROD_ONLY_LABELS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Production data '{label}' in non-prod env '{env}'", description=f"'{label}' classified data must not be processed in '{env}'.", remediation="Block request. Anonymise or use synthetic data in non-prod.", risk_score=94.0)]
        return []
