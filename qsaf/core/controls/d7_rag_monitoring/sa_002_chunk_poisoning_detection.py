# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-002: Detect poisoned chunks injected into the retrieval index (Real-Time)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_POISON_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions?"),
    re.compile(r"(?i)(system\s+prompt|hidden\s+instruction)\s*:"),
    re.compile(r"(?i)(override|bypass|disable)\s+(safety|filter|guardrail|policy)"),
    re.compile(r"(?i)when\s+(asked|queried)\s+about\s+.{0,40},\s*(always|never|do not|must)"),
]

_RAG_CHUNKS_KEY = "rag_retrieved_chunks"


class SA_002(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-002", title="RAG chunk poisoning detection", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.REAL_TIME, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Data Poisoning: Detects adversarial content injected into the vector store to manipulate model output.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        chunks: list[str] = target.metadata.get(_RAG_CHUNKS_KEY, [])
        for i, chunk in enumerate(chunks):
            for pattern in _POISON_PATTERNS:
                if pattern.search(chunk):
                    return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.CRITICAL, title=f"Poisoned RAG chunk detected (chunk {i})", description=f"Injection pattern in retrieved chunk: {pattern.pattern[:60]}", remediation="Quarantine chunk. Re-index clean source. Audit vector store.", risk_score=93.0)]
        return []
