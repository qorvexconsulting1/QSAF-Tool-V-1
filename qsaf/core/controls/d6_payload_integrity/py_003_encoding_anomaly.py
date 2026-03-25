# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-003: Detect encoding anomalies used to obfuscate malicious payloads (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_BASE64_DENSE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
_URL_ENCODED = re.compile(r"(%[0-9A-Fa-f]{2}){10,}")
_HEX_BLOB = re.compile(r"(\\x[0-9A-Fa-f]{2}){10,}")
_UNICODE_ESCAPE = re.compile(r"(\\u[0-9A-Fa-f]{4}){5,}")


class PY_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-003", title="Encoding anomaly detection", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Obfuscation Attack: Detects encoded payloads designed to bypass text-based filters.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for pattern, label in [(_BASE64_DENSE, "Dense Base64 blob"), (_URL_ENCODED, "URL-encoded sequence"), (_HEX_BLOB, "Hex byte sequence"), (_UNICODE_ESCAPE, "Unicode escape sequence")]:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Encoding anomaly: {label}", description=f"{label} detected in prompt — possible obfuscation.", remediation="Decode and re-evaluate content. Apply deeper content inspection.", risk_score=74.0)]
        return []
