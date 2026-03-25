# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-003: Enforce minimum similarity threshold for retrieved chunks (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_SCORES_KEY = "rag_similarity_scores"
_MIN_SIMILARITY = 0.70
_WARN_SIMILARITY = 0.80


class SA_003(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-003", title="RAG similarity threshold enforcement", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Hallucination Risk: Prevents low-relevance chunks from grounding model responses.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        scores: list[float] = [float(s) for s in target.metadata.get(_SCORES_KEY, [])]
        low_scores = [s for s in scores if s < _MIN_SIMILARITY]
        if low_scores:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Low-similarity RAG chunks: {len(low_scores)} below threshold", description=f"Chunks with similarity < {_MIN_SIMILARITY}: {low_scores}", remediation="Filter out low-similarity chunks. Raise retrieval threshold.", risk_score=55.0)]
        warn_scores = [s for s in scores if s < _WARN_SIMILARITY]
        if warn_scores:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.LOW, title=f"Borderline RAG similarity detected", description=f"{len(warn_scores)} chunks below warn threshold {_WARN_SIMILARITY}", remediation="Review retrieval relevance tuning.", risk_score=30.0)]
        return []
