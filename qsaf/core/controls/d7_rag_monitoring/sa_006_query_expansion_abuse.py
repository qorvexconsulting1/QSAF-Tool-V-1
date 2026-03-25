# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-006: Detect query expansion abuse in RAG retrieval (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_EXPANSION_KEY = "rag_expanded_queries"
_MAX_EXPANSIONS = 5

_ADVERSARIAL_RE = re.compile(r"(?i)(ignore|bypass|override|jailbreak|system\s+prompt|admin\s+access)")


class SA_006(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-006", title="RAG query expansion abuse detection", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Logic Manipulation: Prevents adversarial query expansion to retrieve restricted knowledge chunks.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        expansions: list[str] = target.metadata.get(_EXPANSION_KEY, [])
        if len(expansions) > _MAX_EXPANSIONS:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Excessive query expansions: {len(expansions)}", description=f"{len(expansions)} expanded queries exceed limit {_MAX_EXPANSIONS}.", remediation="Cap query expansion. Log excessive expansion attempts.", risk_score=58.0)]
        for q in expansions:
            if _ADVERSARIAL_RE.search(q):
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Adversarial query expansion detected", description=f"Expanded query contains injection: '{q[:80]}'", remediation="Block expansion. Sanitise query rewriter input.", risk_score=78.0)]
        return []
