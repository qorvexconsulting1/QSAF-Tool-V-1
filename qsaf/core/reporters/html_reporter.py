# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF HTML Reporter — full Jinja2 template with severity badges, risk gauge, domain breakdown."""
from __future__ import annotations
from collections import Counter
from qsaf.core.models import AssessmentResult, ControlFinding, Report, Severity
from qsaf.core.reporters.base_reporter import BaseReporter

_SEV_COLOR = {
    Severity.CRITICAL: ("#dc2626", "#fef2f2"),
    Severity.HIGH:     ("#ea580c", "#fff7ed"),
    Severity.MEDIUM:   ("#ca8a04", "#fefce8"),
    Severity.LOW:      ("#2563eb", "#eff6ff"),
    Severity.INFO:     ("#6b7280", "#f9fafb"),
}

_CSS = """
:root{--radius:6px;--shadow:0 1px 3px rgba(0,0,0,.12)}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#1e293b;padding:2rem}
.container{max-width:1100px;margin:0 auto}
header{background:#0f172a;color:#f8fafc;border-radius:var(--radius);padding:1.5rem 2rem;margin-bottom:1.5rem}
header h1{font-size:1.5rem;font-weight:700}
header .subtitle{opacity:.7;font-size:.9rem;margin-top:.25rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin-bottom:1.5rem}
.card{background:#fff;border-radius:var(--radius);box-shadow:var(--shadow);padding:1.25rem;text-align:center}
.card .value{font-size:2rem;font-weight:800;line-height:1}
.card .label{font-size:.8rem;color:#64748b;margin-top:.4rem;text-transform:uppercase;letter-spacing:.04em}
.risk-bar{height:12px;background:#e2e8f0;border-radius:6px;overflow:hidden;margin:.5rem 0}
.risk-fill{height:100%;border-radius:6px;transition:width .6s}
.section{background:#fff;border-radius:var(--radius);box-shadow:var(--shadow);padding:1.5rem;margin-bottom:1rem}
.section h2{font-size:1.05rem;font-weight:700;border-bottom:1px solid #e2e8f0;padding-bottom:.75rem;margin-bottom:1rem}
.finding{border-left:4px solid;border-radius:0 var(--radius) var(--radius) 0;padding:1rem;margin-bottom:.75rem}
.finding h3{font-size:.95rem;font-weight:600;display:flex;align-items:center;gap:.5rem}
.finding p{font-size:.875rem;margin-top:.4rem;color:#475569}
.finding .meta{font-size:.75rem;color:#94a3b8;margin-top:.5rem;display:flex;gap:1rem;flex-wrap:wrap}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:.75rem;font-weight:600;letter-spacing:.02em}
.remediation{font-size:.8rem;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:4px;padding:.5rem .75rem;margin-top:.5rem;color:#166534}
table{width:100%;border-collapse:collapse;font-size:.875rem}
th,td{padding:.6rem .75rem;border:1px solid #e2e8f0;text-align:left}
th{background:#f8fafc;font-weight:600}
.domain-bar{display:flex;align-items:center;gap:.5rem}
.domain-fill{height:8px;background:#3b82f6;border-radius:4px}
footer{text-align:center;font-size:.75rem;color:#94a3b8;margin-top:2rem}
"""


def _risk_color(score: float) -> str:
    if score >= 75:
        return "#dc2626"
    if score >= 50:
        return "#ea580c"
    if score >= 25:
        return "#ca8a04"
    return "#22c55e"


def _finding_html(f: ControlFinding) -> str:
    border_color, bg_color = _SEV_COLOR.get(f.severity, ("#6b7280", "#f9fafb"))
    rem_html = f'<div class="remediation">&#x1F527; {f.remediation}</div>' if f.remediation else ""
    evidence_html = f'<div class="meta"><span>Evidence: <code>{f.evidence[:80]}</code></span></div>' if f.evidence else ""
    return (
        f'<div class="finding" style="border-color:{border_color};background:{bg_color}">'
        f'<h3>'
        f'<span class="badge" style="background:{border_color}">{f.severity.value}</span>'
        f'[{f.control_id}] {f.title}'
        f'</h3>'
        f'<p>{f.description}</p>'
        f'{evidence_html}'
        f'{rem_html}'
        f'<div class="meta">'
        f'<span>{f.domain.value}</span>'
        f'<span>{f.maestro_layer.value}</span>'
        f'<span>Risk: <strong>{f.risk_score:.1f}</strong></span>'
        f'<span>{f.enforcement.value}</span>'
        f'</div>'
        f'</div>'
    )


def _domain_table(findings: list[ControlFinding]) -> str:
    if not findings:
        return "<p><em>No findings.</em></p>"
    domain_counts: Counter = Counter(f.domain.value for f in findings)
    max_count = max(domain_counts.values(), default=1)
    rows = ""
    for domain, count in sorted(domain_counts.items(), key=lambda x: -x[1]):
        pct = int(count / max_count * 100)
        rows += (
            f"<tr><td>{domain}</td><td>{count}</td>"
            f'<td><div class="domain-bar"><div class="domain-fill" style="width:{pct}px"></div></div></td></tr>'
        )
    return f"<table><tr><th>Domain</th><th>Findings</th><th>Volume</th></tr>{rows}</table>"


class HTMLReporter(BaseReporter):
    def render_result(self, result: AssessmentResult) -> str:
        risk = result.overall_risk_score
        risk_color = _risk_color(risk)
        findings_html = "".join(_finding_html(f) for f in result.findings) or "<p><em>No findings — assessment passed.</em></p>"
        sev_counts = Counter(f.severity.value for f in result.findings)
        domain_section = _domain_table(result.findings)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QSAF Assessment Report — {result.assessment_id[:8]}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>QSAF Assessment Report</h1>
    <div class="subtitle">Qorvex Security AI Framework &nbsp;·&nbsp; {result.timestamp.strftime('%Y-%m-%d %H:%M UTC')}</div>
  </header>

  <div class="cards">
    <div class="card">
      <div class="value" style="color:{risk_color}">{risk:.1f}</div>
      <div class="label">Risk Score</div>
      <div class="risk-bar"><div class="risk-fill" style="width:{risk}%;background:{risk_color}"></div></div>
    </div>
    <div class="card">
      <div class="value">{result.finding_count}</div>
      <div class="label">Total Findings</div>
    </div>
    <div class="card">
      <div class="value" style="color:#dc2626">{sev_counts.get('CRITICAL', 0)}</div>
      <div class="label">Critical</div>
    </div>
    <div class="card">
      <div class="value" style="color:#ea580c">{sev_counts.get('HIGH', 0)}</div>
      <div class="label">High</div>
    </div>
    <div class="card">
      <div class="value">{len(result.controls_run)}</div>
      <div class="label">Controls Run</div>
    </div>
    <div class="card">
      <div class="value">{result.duration_ms:.0f}ms</div>
      <div class="label">Duration</div>
    </div>
  </div>

  <div class="section">
    <h2>Domain Breakdown</h2>
    {domain_section}
  </div>

  <div class="section">
    <h2>Findings ({result.finding_count})</h2>
    {findings_html}
  </div>

  <div class="section">
    <h2>Assessment Metadata</h2>
    <table>
      <tr><th>Assessment ID</th><td><code>{result.assessment_id}</code></td></tr>
      <tr><th>Policy Fingerprint</th><td><code>{result.policy_fingerprint}</code></td></tr>
      <tr><th>Controls Passed</th><td>{len(result.controls_passed)}</td></tr>
      <tr><th>Controls Failed</th><td>{len(result.controls_failed)}</td></tr>
      <tr><th>Session ID</th><td><code>{result.target.session_id}</code></td></tr>
    </table>
  </div>

  <footer>Generated by QSAF Control Book &nbsp;·&nbsp; Qorvex Consulting &nbsp;·&nbsp; Apache 2.0</footer>
</div>
</body>
</html>"""

    def render_report(self, report: Report) -> str:
        parts = [self.render_result(r) for r in report.results]
        return "\n<!-- NEXT RESULT -->\n".join(parts)
