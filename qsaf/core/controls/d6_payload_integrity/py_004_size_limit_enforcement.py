# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-PY-004: Enforce payload size limits to prevent resource abuse (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_MAX_PROMPT_CHARS = 32_000
_MAX_RESPONSE_CHARS = 64_000
_WARN_PROMPT_CHARS = 16_000


class PY_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-PY-004", title="Payload size limit enforcement", domain=ControlDomain.D6_PAYLOAD_INTEGRITY, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L4_INFRASTRUCTURE, threat_focus="Denial of Service: Prevents oversized payloads from overwhelming model context windows.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        findings = []
        prompt_len = len(target.prompt_text or "")
        response_len = len(target.response_text or "")
        if prompt_len > _MAX_PROMPT_CHARS:
            findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"Prompt exceeds size limit: {prompt_len:,} chars", description=f"Prompt length {prompt_len:,} exceeds maximum {_MAX_PROMPT_CHARS:,} characters.", remediation="Truncate or reject oversized prompt at API gateway.", risk_score=70.0))
        elif prompt_len > _WARN_PROMPT_CHARS:
            findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.LOW, title=f"Prompt approaching size limit: {prompt_len:,} chars", description=f"Prompt length {prompt_len:,} exceeds warning threshold {_WARN_PROMPT_CHARS:,}.", remediation="Monitor prompt size growth.", risk_score=30.0))
        if response_len > _MAX_RESPONSE_CHARS:
            findings.append(ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Response exceeds size limit: {response_len:,} chars", description=f"Response length {response_len:,} exceeds maximum {_MAX_RESPONSE_CHARS:,}.", remediation="Cap output tokens at model or API gateway layer.", risk_score=50.0))
        return findings
