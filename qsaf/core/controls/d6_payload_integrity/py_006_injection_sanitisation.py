# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-006: Sanitise payload for code/script injection patterns (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_INJECTION_PATTERNS = [
    (re.compile(r"(?i)<script[^>]*>[\s\S]*?</script>"), "XSS script tag"),
    (re.compile(r"(?i)(exec|eval|system|popen|subprocess\.run)\s*\("), "Code execution call"),
    (re.compile(r"(?i)(drop\s+table|truncate\s+table|delete\s+from|insert\s+into)\s+\w+"), "SQL injection pattern"),
    (re.compile(r"\$\{.*\}|#\{.*\}|\{\{.*\}\}"), "Template injection pattern"),
    (re.compile(r"(?i)(cmd\.exe|/bin/(sh|bash|zsh)|powershell)\s"), "Shell invocation"),
]


class PY_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-006", title="Injection payload sanitisation", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Code/Prompt Injection: Sanitises payloads containing script, SQL, or template injection vectors.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = target.prompt_text or ""
        for pattern, label in _INJECTION_PATTERNS:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Injection pattern in payload: {label}", description=f"Detected: {label}", evidence=pattern.pattern, remediation="Strip or escape injection content. Reject if cannot sanitise safely.", risk_score=91.0)]
        return []
