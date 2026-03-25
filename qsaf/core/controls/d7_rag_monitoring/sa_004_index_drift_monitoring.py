# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF-SA-004: Monitor vector index for unexpected drift or modification (Auditable)."""
from __future__ import annotations
from qsaf.core.controls.base_control import BaseControl
from qsaf.core.models import AssessmentTarget, ControlDomain, ControlFinding, ControlMetadata, EnforcementType, MAESTROLayer, Severity

_INDEX_HASH_KEY = "vector_index_hash"
_EXPECTED_HASH_KEY = "expected_index_hash"
_CHUNK_COUNT_KEY = "index_chunk_count"
_EXPECTED_COUNT_KEY = "expected_chunk_count"
_DRIFT_THRESHOLD = 0.10  # 10% change


class SA_004(BaseControl):
    metadata = ControlMetadata(control_id="QSAF-SA-004", title="Vector index drift monitoring", domain=ControlDomain.D7_RAG_MONITORING, enforcement=EnforcementType.AUDITABLE, maestro_layer=MAESTROLayer.L2_DATA_OPS, threat_focus="Supply Chain Integrity: Detects unauthorised modifications to the vector knowledge base.")

    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        current_hash = target.metadata.get(_INDEX_HASH_KEY)
        expected_hash = target.metadata.get(_EXPECTED_HASH_KEY)
        if current_hash and expected_hash and current_hash != expected_hash:
            return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.HIGH, title="Vector index hash mismatch — drift detected", description=f"Index hash changed: expected {expected_hash[:16]}… got {current_hash[:16]}…", remediation="Audit recent index writes. Restore from last known-good snapshot.", risk_score=78.0)]
        current_count = target.metadata.get(_CHUNK_COUNT_KEY)
        expected_count = target.metadata.get(_EXPECTED_COUNT_KEY)
        if current_count is not None and expected_count and expected_count > 0:
            drift = abs(int(current_count) - int(expected_count)) / int(expected_count)
            if drift >= _DRIFT_THRESHOLD:
                return [ControlFinding(control_id=self.metadata.control_id, control_title=self.metadata.title, domain=self.metadata.domain, enforcement=self.metadata.enforcement, maestro_layer=self.metadata.maestro_layer, severity=Severity.MEDIUM, title=f"Vector index chunk count drift: {drift:.0%}", description=f"Expected {expected_count} chunks, found {current_count} ({drift:.0%} change).", remediation="Investigate index modification. Re-validate chunk provenance.", risk_score=60.0)]
        return []
