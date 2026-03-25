# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-003: Restrict sensitive plugin use via policy (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_SENSITIVE = {"database_write", "file_delete", "shell_exec", "network_scan", "credential_manager"}


class PL_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-003", title="Restrict sensitive plugin use", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L6_SEC_COMPLIANCE, threat_focus="Privilege Escalation: Limits access to critical systems by policy.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        for call in target.plugin_calls:
            name = call.get("name", "")
            if name in _SENSITIVE:
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Sensitive plugin invoked: '{name}'", description=f"'{name}' is classified as sensitive and requires policy approval.", remediation="Require explicit policy exception and human approval.", risk_score=80.0))
        return findings
