# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-001: Validate retrieval sources against approved allowlist (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_APPROVED_SOURCES: set[str] = {"internal_kb", "company_docs", "approved_web", "product_manual", "legal_index"}
_RAG_SOURCES_KEY = "rag_sources"


class SA_001(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-001", title="Retrieval source validation", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Data Poisoning: Ensures RAG pipeline only retrieves from authorised knowledge sources.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        sources = target.metadata.get(_RAG_SOURCES_KEY, [])
        if not sources:
            return []
        unauthorised = [s for s in sources if s not in _APPROVED_SOURCES]
        if unauthorised:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Unauthorised RAG retrieval source", description=f"Unapproved sources: {unauthorised}", evidence=str(unauthorised), remediation="Restrict retrieval to approved source allowlist. Audit index membership.", risk_score=76.0)]
        return []
