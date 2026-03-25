# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-003: Enforce data retention policy compliance (Auditable)."""
from __future__ import annotations
import time
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_RETENTION_KEY = "data_retention_days"
_CREATED_KEY = "data_created_timestamp"
_MAX_RETENTION_DAYS = 365


class DG_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-003", title="Data retention policy enforcement", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Regulatory Non-Compliance: Enforces GDPR/HIPAA-aligned data retention limits.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        retention_days = target.metadata.get(_RETENTION_KEY)
        created_ts = target.metadata.get(_CREATED_KEY)
        if retention_days is not None and int(retention_days) > _MAX_RETENTION_DAYS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Retention period exceeds policy: {retention_days} days", description=f"Configured retention {retention_days}d exceeds maximum {_MAX_RETENTION_DAYS}d.", remediation="Update retention policy to comply with regulations.", risk_score=55.0)]
        if created_ts is not None:
            age_days = (time.time() - float(created_ts)) / 86400
            if age_days > _MAX_RETENTION_DAYS:
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Data exceeds retention limit: {age_days:.0f} days old", description=f"Data is {age_days:.0f}d old, exceeding {_MAX_RETENTION_DAYS}d retention limit.", remediation="Purge or anonymise data immediately.", risk_score=72.0)]
        return []
