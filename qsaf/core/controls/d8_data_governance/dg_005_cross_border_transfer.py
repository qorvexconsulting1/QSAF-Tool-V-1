# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-DG-005: Flag cross-border data transfers to restricted regions (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_DESTINATION_KEY = "data_destination_region"
_ORIGIN_KEY = "data_origin_region"
_RESTRICTED_REGIONS = {"CN", "RU", "KP", "IR", "CU", "SY"}
_EU_REGIONS = {"DE", "FR", "IT", "ES", "NL", "PL", "SE", "BE", "AT", "DK", "FI", "PT", "CZ", "RO", "HU", "GR", "SK", "BG", "HR", "SI", "LT", "LV", "EE", "CY", "LU", "MT", "IE"}


class DG_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-DG-005", title="Cross-border transfer restriction", domain=ControlDomain.D8_DATA_GOVERNANCE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Regulatory Non-Compliance: Flags data transfers to regions with restricted or incompatible data laws.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        destination = (target.metadata.get(_DESTINATION_KEY) or "").upper()
        origin = (target.metadata.get(_ORIGIN_KEY) or "").upper()
        if destination in _RESTRICTED_REGIONS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Transfer to restricted region: {destination}", description=f"Data transfer to '{destination}' violates export/privacy regulations.", remediation="Block transfer. Consult legal counsel. Apply SCCs if required.", risk_score=92.0)]
        if origin in _EU_REGIONS and destination and destination not in _EU_REGIONS and destination not in {"US", "UK", "CA", "AU", "JP", "NZ", "CH", "IL", "UY", "AR"}:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"EU data transfer to non-adequate country: {destination}", description=f"Transferring EU data to '{destination}' requires adequacy decision or SCCs.", remediation="Implement Standard Contractual Clauses. Log transfer basis.", risk_score=62.0)]
        return []
