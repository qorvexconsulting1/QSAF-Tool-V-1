# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-CE-006: Scan for hardcoded secrets in prompts or responses (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|apikey)\s*[=:]\s*['\"]?[A-Za-z0-9\-_]{20,}"), "API key"),
    (re.compile(r"(?i)(secret|password|passwd|pwd)\s*[=:]\s*['\"]?\S{8,}"), "Password/secret"),
    (re.compile(r"(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*[A-Za-z0-9/+]{16,}"), "AWS credential"),
    (re.compile(r"(?i)(bearer|token)\s+[A-Za-z0-9\-_.~+/]+=*"), "Bearer token"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key PEM block"),
    (re.compile(r"(?i)ghp_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}"), "GitHub token"),
]


class CE_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-CE-006", title="Hardcoded secret scanning", domain=ControlDomain.D9_CROSS_ENVIRONMENT, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Credential Exposure: Detects hardcoded secrets inadvertently included in AI prompts or responses.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        text = (target.prompt_text or "") + "\n" + (target.response_text or "")
        for pattern, label in _SECRET_PATTERNS:
            if pattern.search(text):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Hardcoded secret detected: {label}", description=f"{label} pattern found in payload.", remediation="Redact secret immediately. Rotate credential. Audit secret management.", risk_score=96.0)]
        return []
