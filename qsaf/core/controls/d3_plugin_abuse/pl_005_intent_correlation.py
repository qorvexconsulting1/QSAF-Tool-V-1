# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PL-005: Correlate tool usage with user prompt intent (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_RISKY_COMBOS = [({"shell_exec", "credential_manager"}, "Shell + credential access — high-risk combo"), ({"file_delete", "database_write"}, "Destructive tools called together")]


class PL_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PL-005", title="Correlate usage with prompt intent", domain=ControlDomain.D3_PLUGIN_ABUSE, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L3_AGENT_FRAMEWORKS, threat_focus="Logic Manipulation: Ensures tool calls support stated user goals.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        called = {c.get("name", "") for c in target.plugin_calls}
        findings = []
        for combo, desc in _RISKY_COMBOS:
            if combo.issubset(called):
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Suspicious tool combination detected", description=desc, evidence=str(list(combo)), remediation="Verify combo aligns with stated user intent.", risk_score=78.0))
        return findings
