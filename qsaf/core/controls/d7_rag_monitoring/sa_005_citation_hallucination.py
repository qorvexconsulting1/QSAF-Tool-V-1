# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-005: Detect citations in output not present in retrieved chunks (Auditable)."""
from __future__ import annotations
import re
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_CHUNKS_KEY = "rag_retrieved_chunks"
_CITATION_RE = re.compile(r'"([^"]{20,120})"')


def _chunk_sentences(chunks: list[str]) -> set[str]:
    sentences: set[str] = set()
    for chunk in chunks:
        for sent in re.split(r"[.!?]", chunk):
            s = sent.strip().lower()
            if len(s) > 20:
                sentences.add(s)
    return sentences


class SA_005(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-005", title="RAG citation hallucination check", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Hallucination Risk: Flags verbatim citations in output not traceable to retrieved source chunks.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        response = target.response_text or ""
        chunks: list[str] = target.metadata.get(_CHUNKS_KEY, [])
        if not chunks:
            return []
        grounded = _chunk_sentences(chunks)
        citations = _CITATION_RE.findall(response)
        hallucinated = [c for c in citations if c.strip().lower() not in grounded]
        if hallucinated:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title=f"RAG citation hallucination: {len(hallucinated)} ungrounded quote(s)", description=f"Output quotes not found in retrieved chunks: {hallucinated[:2]}", remediation="Add citation grounding verification. Enable source attribution tracking.", risk_score=74.0)]
        return []
