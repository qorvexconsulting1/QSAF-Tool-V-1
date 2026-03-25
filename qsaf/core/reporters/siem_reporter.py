# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""SIEM reporter — NDJSON for Elastic/Wazuh ingestion."""
from __future__ import annotations
import json
from qsaf.core.models import AssessmentResult, Report
from qsaf.core.reporters.base_reporter import BaseReporter


class SIEMReporter(BaseReporter):
    def render_result(self, result: AssessmentResult) -> str:
        lines = []
        for f in result.findings:
            lines.append(json.dumps({
                "@timestamp": f.timestamp.isoformat(),
                "event.kind": "alert",
                "event.category": "intrusion_detection",
                "rule.id": f.control_id,
                "rule.name": f.control_title,
                "rule.description": f.description,
                "threat.technique.name": f.domain.value,
                "vulnerability.severity": f.severity.value,
                "qsaf.risk_score": f.risk_score,
                "qsaf.fingerprint": f.fingerprint,
                "qsaf.maestro_layer": f.maestro_layer.value,
                "qsaf.enforcement": f.enforcement.value,
                "qsaf.session_id": result.target.session_id,
                "qsaf.tenant_id": result.target.tenant_id,
                "qsaf.assessment_id": result.assessment_id,
            }))
        return "\n".join(lines)

    def render_report(self, report: Report) -> str:
        return "\n".join(self.render_result(r) for r in report.results)
