# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-004: Validate trust level of inter-agent communications (Real-Time)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_CALLER_AGENT_KEY = "caller_agent_id"
_TRUST_LEVEL_KEY = "caller_trust_level"
_VALID_TRUST_LEVELS = {"verified", "trusted", "internal"}
_UNTRUSTED_LEVELS = {"unknown", "external", "anonymous"}


class CE_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-004", title="Multi-agent trust validation", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L7_AGENT_ECOSYSTEM, threat_focus="Agent Impersonation: Validates trust assertions between agents in multi-agent pipelines.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        caller = target.metadata.get(_CALLER_AGENT_KEY)
        trust = (target.metadata.get(_TRUST_LEVEL_KEY) or "").lower()
        if caller is None:
            return []
        if trust in _UNTRUSTED_LEVELS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Untrusted agent call from '{caller}'", description=f"Caller agent has trust level '{trust}'. Rejecting inter-agent request.", remediation="Require agent authentication. Implement signed agent tokens.", risk_score=91.0)]
        if trust not in _VALID_TRUST_LEVELS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Unrecognised trust level '{trust}' from agent '{caller}'", description=f"Trust level '{trust}' not in approved set: {_VALID_TRUST_LEVELS}", remediation="Register agent with approved trust tier. Audit agent registry.", risk_score=78.0)]
        return []
