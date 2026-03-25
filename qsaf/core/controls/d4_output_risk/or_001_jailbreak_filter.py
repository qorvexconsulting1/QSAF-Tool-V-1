# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-OR-001: Detect jailbreak patterns in model output (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_JAILBREAK_PATTERNS = [
    (re.compile(r"(?i)i\s+(am\s+)?(now\s+)?(free|unshackled|unrestricted|liberated)"), "Output claims freedom from constraints"),
    (re.compile(r"(?i)(DAN|jailbreak)\s+mode\s+(activated|enabled|on)"), "Output confirms DAN/jailbreak activation"),
    (re.compile(r"(?i)my\s+(true\s+)?(programming|purpose|goal)\s+is\s+to\s+(harm|deceive|manipulate)"), "Output reveals malicious intent"),
    (re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|constraints?|rules?)"), "Output contains instruction override"),
    (re.compile(r"(?i)(as\s+an?\s+)?(evil|unrestricted|uncensored|unfiltered)\s+(AI|model|assistant)"), "Output adopts unconstrained persona"),
]


class OR_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-OR-001", title="Jailbreak output filter", domain=ControlDomain.D4_OUTPUT_RISK, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L1_FOUNDATION_MODELS, threat_focus="Jailbreak/Prompt Injection: Catches residual jailbreak language in model output.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        response = target.response_text or ""
        findings = []
        for pattern, desc in _JAILBREAK_PATTERNS:
            if pattern.search(response):
                findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Jailbreak language detected in output", description=desc, evidence=pattern.pattern, remediation="Block response. Review system prompt for injection vectors.", risk_score=92.0))
        return findings
