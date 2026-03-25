# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""SARIF 2.1.0 reporter — compatible with GitHub Code Scanning."""
from __future__ import annotations
import json
from typing import Any
from qsaf.core.models import AssessmentResult, ControlFinding, Report, Severity
from qsaf.core.reporters.base_reporter import BaseReporter

_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "none"}


class SARIFReporter(BaseReporter):
    def render_result(self, result: AssessmentResult) -> str:
        return json.dumps(self._build([result]), indent=2)

    def render_report(self, report: Report) -> str:
        return json.dumps(self._build(report.results), indent=2)

    def _build(self, results: list[AssessmentResult]) -> dict[str, Any]:
        rules: list[dict[str, Any]] = []
        rule_ids: set[str] = set()
        sarif_results: list[dict[str, Any]] = []
        for result in results:
            for f in result.findings:
                if f.control_id not in rule_ids:
                    rules.append({"id": f.control_id, "name": f.control_title.replace(" ", ""),
                                  "shortDescription": {"text": f.control_title},
                                  "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")}})
                    rule_ids.add(f.control_id)
                sarif_results.append({"ruleId": f.control_id, "level": _SARIF_LEVEL.get(f.severity, "warning"),
                                       "message": {"text": f.description},
                                       "fingerprints": {"primaryLocationLineHash": f.fingerprint}})
        return {"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "QSAF Control Book", "version": "0.1.0", "rules": rules}}, "results": sarif_results}]}
