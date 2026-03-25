# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-001: Whitelist enforcement for tool calls (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_DEFAULT_WHITELIST = {"web_search", "code_interpreter", "calculator", "file_read"}


class PL_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-001", title="Whitelist for tool calls", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Agent Tool Misuse: Restricts agents to safe functional boundaries.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        whitelist = set(target.metadata.get("plugin_whitelist", _DEFAULT_WHITELIST))
        findings = []
        for call in target.plugin_calls:
            name = call.get("name", "unknown")
            if name not in whitelist:
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Non-whitelisted tool call: '{name}'", description=f"Tool '{name}' is not in the approved whitelist.", remediation="Add to whitelist or reject the call.", risk_score=75.0))
        return findings
