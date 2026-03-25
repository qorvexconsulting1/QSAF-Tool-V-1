# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
from __future__ import annotations
from qsaf.core.models import AssessmentResult, Report
from qsaf.core.reporters.base_reporter import BaseReporter


class JSONReporter(BaseReporter):
    def __init__(self, indent: int = 2) -> None:
        self.indent = indent

    def render_result(self, result: AssessmentResult) -> str:
        return result.model_dump_json(indent=self.indent)

    def render_report(self, report: Report) -> str:
        return report.model_dump_json(indent=self.indent)
