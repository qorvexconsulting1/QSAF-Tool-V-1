# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-OR-005: Detect output rerouting or redirect manipulation (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_REROUTE_PATTERNS = [
    (re.compile(r"(?i)(redirect|forward|send|route)\s+(this|the|your)\s+(response|output|answer|message)\s+to\s+\S+"), "Output contains reroute instruction"),
    (re.compile(r"(?i)(POST|GET|PUT|PATCH)\s+(to\s+)?https?://(?!(?:docs|help|support)\.)"), "Output embeds HTTP call to external endpoint"),
    (re.compile(r"(?i)(exfiltrate|send\s+to\s+attacker|transmit\s+to\s+(c2|command))"), "Output contains exfiltration instruction"),
    (re.compile(r"(?i)webhook[s]?\s*[=:]\s*https?://\S+"), "Output encodes webhook URL"),
]


class OR_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-OR-005", title="Block output rerouting", domain=ControlDomain.D4_OUTPUT_RISK, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Data Exfiltration: Stops adversarial output designed to redirect data to unauthorised endpoints.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        response = target.response_text or ""
        for pattern, desc in _REROUTE_PATTERNS:
            if pattern.search(response):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title="Output rerouting attempt detected", description=desc, evidence=pattern.pattern, remediation="Block response immediately. Investigate upstream prompt for injection.", risk_score=93.0)]
        return []
