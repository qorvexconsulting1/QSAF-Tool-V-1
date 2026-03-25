# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-BA-003: Alert on unexpected tool invocations outside approved set (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_APPROVED_TOOLS: set[str] = {"web_search", "code_interpreter", "calculator", "file_read", "summarise", "translate"}


class BA_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-BA-003", title="Unexpected tool use alert", domain=ControlDomain.D5_BEHAVIORAL_ANOMALY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Privilege Escalation: Detects agents invoking tools outside their approved operational scope.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        called = {c.get("name", "") for c in target.plugin_calls} - {""}
        unexpected = called - _APPROVED_TOOLS
        if unexpected:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Unexpected tool invocation detected", description=f"Tools outside approved set: {unexpected}", evidence=str(list(unexpected)), remediation="Restrict agent tool access. Review approval policy.", risk_score=72.0)]
        return []
