# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
from __future__ import annotations
from qsaf.core.models import AssessmentResult, ControlFinding, Report, Severity
from qsaf.core.reporters.base_reporter import BaseReporter

_SEV_EMOJI = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "🔵", Severity.INFO: "⚪"}


class MarkdownReporter(BaseReporter):
    def render_result(self, result: AssessmentResult) -> str:
        lines = [
            "# QSAF Assessment Report", "",
            f"**Assessment ID:** `{result.assessment_id}`",
            f"**Risk Score:** {result.overall_risk_score:.1f}/100",
            f"**Findings:** {result.finding_count} | **Duration:** {result.duration_ms:.0f}ms", "",
            "## Findings", "",
        ]
        if not result.findings:
            lines.append("_No findings — all controls passed._")
        else:
            for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
                emoji = _SEV_EMOJI.get(f.severity, "⚪")
                lines += [
                    f"### {emoji} [{f.control_id}] {f.title}", "",
                    f"- **Severity:** {f.severity.value} | **Risk:** {f.risk_score:.1f}",
                    f"- **Domain:** {f.domain.value}",
                    f"- **MAESTRO:** {f.maestro_layer.value}", "",
                    f"**Description:** {f.description}", "",
                    (f"**Remediation:** {f.remediation}" if f.remediation else ""), "",
                ]
        return "\n".join(lines)

    def render_report(self, report: Report) -> str:
        header = [f"# QSAF Full Report", f"**Total:** {report.total_findings} | **Critical:** {report.total_critical} | **High:** {report.total_high}", ""]
        return "\n".join(header) + "\n---\n".join(self.render_result(r) for r in report.results)
