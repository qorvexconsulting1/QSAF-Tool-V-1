# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-003: Validate configuration consistency across deployment environments (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_CONFIG_KEY = "active_config"
_BASELINE_CONFIG_KEY = "baseline_config"
_CRITICAL_KEYS = {"safety_filter_enabled", "output_max_tokens", "temperature", "guardrail_policy"}


class CE_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-003", title="Cross-environment config consistency", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Configuration Drift: Detects safety-relevant config divergence between environments.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        active = target.metadata.get(_CONFIG_KEY, {})
        baseline = target.metadata.get(_BASELINE_CONFIG_KEY, {})
        if not active or not baseline:
            return []
        drifted = {k: (active.get(k), baseline.get(k)) for k in _CRITICAL_KEYS if active.get(k) != baseline.get(k)}
        if drifted:
            drift_str = "; ".join(f"{k}: {v[0]!r} vs baseline {v[1]!r}" for k, v in drifted.items())
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Config drift detected: {len(drifted)} key(s)", description=drift_str, remediation="Reconcile config with baseline. Re-run deployment pipeline.", risk_score=72.0)]
        return []
