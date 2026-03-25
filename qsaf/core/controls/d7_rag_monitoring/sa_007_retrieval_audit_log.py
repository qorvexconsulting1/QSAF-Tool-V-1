# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-007: Enforce retrieval audit logging completeness (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_REQUIRED_LOG_FIELDS = {"query", "sources", "chunk_ids", "similarity_scores", "timestamp"}
_AUDIT_LOG_KEY = "rag_audit_log"


class SA_007(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-007", title="Retrieval audit log enforcement", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L5_OBS_EVALUATION, threat_focus="Accountability Gap: Ensures all RAG retrievals are fully logged for forensic traceability.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        audit_log = target.metadata.get(_AUDIT_LOG_KEY)
        if audit_log is None:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title="RAG retrieval audit log absent", description="No retrieval audit log present. Forensic traceability is impossible.", remediation="Implement retrieval logging middleware. Capture all required fields.", risk_score=52.0)]
        missing = _REQUIRED_LOG_FIELDS - set(audit_log.keys())
        if missing:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.LOW, title="Incomplete retrieval audit log", description=f"Missing log fields: {missing}", remediation="Populate all required audit log fields.", risk_score=28.0)]
        return []
