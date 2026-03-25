# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF Dashboard Reporter — full interactive HTML report combining AIVSS + MAESTRO + findings."""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from qsaf.core.models import AssessmentResult, ControlDomain, MAESTROLayer, Report, Severity
from qsaf.core.reporters.aivss_reporter import AIVSSReporter
from qsaf.core.reporters.maestro_reporter import (
    MAESTROReporter, _AGENTIC_DOMAINS, _TRADITIONAL_DOMAINS,
    _DOMAIN_FACTORS, _AGENTIC_FACTORS, _LAYER_META, _LAYER_ORDER,
)
from qsaf.core.reporters.base_reporter import BaseReporter

_SEV_COLOR = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#ca8a04",
    "LOW":      "#2563eb",
    "INFO":     "#6b7280",
    "NONE":     "#22c55e",
}

_SEV_BG = {
    "CRITICAL": "#fef2f2",
    "HIGH":     "#fff7ed",
    "MEDIUM":   "#fefce8",
    "LOW":      "#eff6ff",
    "INFO":     "#f9fafb",
    "NONE":     "#f0fdf4",
}


def _risk_color(score: float) -> str:
    if score >= 75: return "#dc2626"
    if score >= 50: return "#ea580c"
    if score >= 25: return "#ca8a04"
    return "#22c55e"


def _aivss_color(score: float) -> str:
    if score >= 9.0: return "#dc2626"
    if score >= 7.0: return "#ea580c"
    if score >= 4.0: return "#ca8a04"
    if score > 0:    return "#2563eb"
    return "#22c55e"


def _aivss_label(score: float) -> str:
    if score >= 9.0: return "CRITICAL"
    if score >= 7.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    if score > 0:    return "LOW"
    return "NONE"


class DashboardReporter(BaseReporter):
    """Generates a full interactive HTML dashboard combining AIVSS + MAESTRO + findings.

    Usage:
        reporter = DashboardReporter()
        html = reporter.render_result(result)
        reporter.write(html, "report.html")
    """

    def render_result(self, result: AssessmentResult) -> str:
        aivss_data = AIVSSReporter().compute(result)
        maestro_data = MAESTROReporter().compute(result)

        # ── Findings JSON for JS ──────────────────────────────────────────────
        findings_json = json.dumps([
            {
                "id": f.control_id,
                "title": f.title,
                "severity": f.severity.value,
                "domain": f.domain.value,
                "layer": f.maestro_layer.value,
                "description": f.description,
                "evidence": f.evidence or "",
                "remediation": f.remediation or "",
                "risk": round(f.risk_score, 1),
                "threat_type": "Agentic" if f.domain in _AGENTIC_DOMAINS else "Traditional",
            }
            for f in result.findings
        ])

        # ── Chart data ────────────────────────────────────────────────────────
        sev_counts = Counter(f.severity.value for f in result.findings)
        domain_counts = Counter(f.domain.value for f in result.findings)
        layer_findings = defaultdict(int)
        for f in result.findings:
            layer_findings[f.maestro_layer] += 1

        sev_labels   = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev_values   = [sev_counts.get(s, 0) for s in sev_labels]
        sev_colors   = [_SEV_COLOR[s] for s in sev_labels]

        domain_labels = [d for d, _ in sorted(domain_counts.items(), key=lambda x: -x[1])]
        domain_values = [domain_counts[d] for d in domain_labels]

        layer_labels = [_LAYER_META[l]["short"] + " " + _LAYER_META[l]["name"] for l in _LAYER_ORDER]
        layer_values = [layer_findings.get(l, 0) for l in _LAYER_ORDER]
        layer_colors = [
            _SEV_COLOR.get(lr.max_severity, "#6b7280")
            for lr in maestro_data.layers
        ]

        factor_counts: dict[str, int] = defaultdict(int)
        for f in result.findings:
            for fac in _DOMAIN_FACTORS.get(f.domain, []):
                factor_counts[fac] += 1
        factor_values = [factor_counts.get(fac, 0) for fac in _AGENTIC_FACTORS]

        # short labels for chart
        factor_short = [
            "Non-Determinism",
            "Autonomy",
            "No Trust Boundary",
            "Dynamic Identity & AC",
            "Agent-to-Agent",
        ]

        aivss_score  = aivss_data.aivss_score
        qsaf_score   = result.overall_risk_score
        aivss_col    = _aivss_color(aivss_score)
        aivss_lbl    = _aivss_label(aivss_score)
        risk_col     = _risk_color(qsaf_score)
        total        = result.finding_count
        crit_count   = sev_counts.get("CRITICAL", 0)
        high_count   = sev_counts.get("HIGH", 0)
        domains_hit  = len(domain_counts)
        ts           = result.timestamp.strftime("%Y-%m-%d %H:%M UTC")

        m = aivss_data  # AIVSSResult fields are flat

        # ── Pre-compute all JS data strings (outside f-string to avoid { conflict) ──
        js_findings    = findings_json
        js_sev_color   = json.dumps(_SEV_COLOR)
        js_sev_bg      = json.dumps(_SEV_BG)
        js_layer_data  = json.dumps([
            {
                "id":      _LAYER_META[l]["short"],
                "name":    _LAYER_META[l]["name"],
                "desc":    _LAYER_META[l]["desc"],
                "count":   layer_findings.get(l, 0),
                "max_sev": maestro_data.layers[i].max_severity,
                "trad":    maestro_data.layers[i].traditional_count,
                "agen":    maestro_data.layers[i].agentic_count,
            }
            for i, l in enumerate(_LAYER_ORDER)
        ])
        _trad_seen: dict = {}
        _agen_seen: dict = {}
        for _f in result.findings:
            if _f.domain in _TRADITIONAL_DOMAINS and _f.domain.value not in _trad_seen:
                _trad_seen[_f.domain.value] = sum(1 for x in result.findings if x.domain == _f.domain)
            if _f.domain in _AGENTIC_DOMAINS and _f.domain.value not in _agen_seen:
                _agen_seen[_f.domain.value] = sum(1 for x in result.findings if x.domain == _f.domain)
        js_trad_domains = json.dumps([{"label": k, "count": v} for k, v in sorted(_trad_seen.items(), key=lambda x: -x[1])])
        js_agen_domains = json.dumps([{"label": k, "count": v} for k, v in sorted(_agen_seen.items(), key=lambda x: -x[1])])
        js_factor_labels = json.dumps(factor_short)
        js_factor_values = json.dumps(factor_values)
        js_factor_full   = json.dumps(_AGENTIC_FACTORS)
        js_sev_labels    = json.dumps(sev_labels)
        js_sev_values    = json.dumps(sev_values)
        js_sev_colors    = json.dumps(sev_colors)
        js_domain_labels = json.dumps(domain_labels)
        js_domain_values = json.dumps(domain_values)
        js_layer_labels  = json.dumps(layer_labels)
        js_layer_values  = json.dumps(layer_values)
        js_layer_colors  = json.dumps(layer_colors)
        scope_label      = "Changed" if m.scope > 1.0 else "Unchanged"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QSAF Security Report — {result.assessment_id[:8]}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  :root {{
    --bg: #f1f5f9;
    --surface: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --radius: 12px;
    --shadow: 0 1px 4px rgba(0,0,0,.08), 0 4px 16px rgba(0,0,0,.04);
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Inter', system-ui, sans-serif; background: var(--bg); color: var(--text); min-height: 100vh; }}
  a {{ color: inherit; text-decoration: none; }}
  code {{ font-family: 'SF Mono', 'Fira Code', monospace; font-size: .85em; background: #f1f5f9; padding: 1px 5px; border-radius: 4px; }}

  /* ── Layout ── */
  .topbar {{ background: #0f172a; color: #f8fafc; padding: 1.25rem 2rem; display: flex; align-items: center; justify-content: space-between; }}
  .topbar .brand {{ display: flex; align-items: center; gap: .75rem; }}
  .topbar .logo {{ width: 32px; height: 32px; background: linear-gradient(135deg, #3b82f6, #8b5cf6); border-radius: 8px; display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 1rem; }}
  .topbar h1 {{ font-size: 1.1rem; font-weight: 700; }}
  .topbar .meta {{ font-size: .8rem; opacity: .6; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 2rem 1.5rem; }}

  /* ── Tabs ── */
  .tabs {{ display: flex; gap: .5rem; background: var(--surface); border-radius: var(--radius); padding: .4rem; box-shadow: var(--shadow); margin-bottom: 1.5rem; }}
  .tab {{ flex: 1; padding: .65rem 1rem; text-align: center; border-radius: 8px; font-size: .875rem; font-weight: 500; color: var(--muted); cursor: pointer; transition: all .2s; border: none; background: none; }}
  .tab:hover {{ background: #f1f5f9; color: var(--text); }}
  .tab.active {{ background: #0f172a; color: #f8fafc; font-weight: 600; }}
  .panel {{ display: none; }} .panel.active {{ display: block; }}

  /* ── Cards ── */
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); padding: 1.25rem 1rem; text-align: center; border-top: 4px solid transparent; }}
  .card .val {{ font-size: 2.25rem; font-weight: 800; line-height: 1; }}
  .card .lbl {{ font-size: .75rem; color: var(--muted); margin-top: .35rem; text-transform: uppercase; letter-spacing: .05em; }}
  .card .sub {{ font-size: .8rem; color: var(--muted); margin-top: .25rem; font-weight: 500; }}

  /* ── Section ── */
  .section {{ background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); padding: 1.5rem; margin-bottom: 1.25rem; }}
  .section-title {{ font-size: 1rem; font-weight: 700; margin-bottom: 1.25rem; padding-bottom: .75rem; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: .5rem; }}
  .section-title .icon {{ width: 24px; height: 24px; border-radius: 6px; display: flex; align-items: center; justify-content: center; font-size: .9rem; }}

  /* ── Charts grid ── */
  .charts-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; margin-bottom: 1.25rem; }}
  @media(max-width: 700px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
  .chart-box {{ background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); padding: 1.25rem; }}
  .chart-box h3 {{ font-size: .875rem; font-weight: 600; margin-bottom: 1rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .chart-wrap {{ position: relative; height: 220px; }}

  /* ── AIVSS gauge ── */
  .aivss-hero {{ display: flex; align-items: center; gap: 2.5rem; padding: 1.5rem; background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); margin-bottom: 1.25rem; }}
  .gauge-wrap {{ position: relative; width: 180px; height: 180px; flex-shrink: 0; }}
  .gauge-center {{ position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); text-align: center; }}
  .gauge-score {{ font-size: 2.5rem; font-weight: 800; line-height: 1; }}
  .gauge-label {{ font-size: .8rem; font-weight: 600; letter-spacing: .06em; margin-top: .2rem; }}
  .aivss-details {{ flex: 1; min-width: 0; }}
  .metric-grid {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: .75rem; margin-top: 1rem; }}
  @media(max-width: 700px) {{ .metric-grid {{ grid-template-columns: 1fr 1fr; }} }}
  .metric-card {{ background: #f8fafc; border-radius: 8px; padding: .85rem; border: 1px solid var(--border); }}
  .metric-card .mc-label {{ font-size: .7rem; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); margin-bottom: .3rem; }}
  .metric-card .mc-value {{ font-size: 1.3rem; font-weight: 700; }}
  .metric-card .mc-sub {{ font-size: .75rem; color: var(--muted); margin-top: .15rem; }}

  /* ── Formula box ── */
  .formula-box {{ background: #0f172a; color: #e2e8f0; border-radius: 10px; padding: 1.25rem 1.5rem; font-family: 'SF Mono', monospace; font-size: .825rem; line-height: 1.8; margin-top: 1rem; }}
  .formula-box .hl {{ color: #93c5fd; font-weight: 600; }}
  .formula-box .val {{ color: #86efac; }}

  /* ── MAESTRO layers ── */
  .layer-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 1rem; margin-bottom: 1.25rem; }}
  .layer-card {{ background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); padding: 1.25rem; border-left: 5px solid; }}
  .layer-card .lc-head {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: .5rem; }}
  .layer-card .lc-id {{ font-size: .75rem; font-weight: 700; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }}
  .layer-card .lc-name {{ font-size: .975rem; font-weight: 700; margin-top: .15rem; }}
  .layer-card .lc-desc {{ font-size: .8rem; color: var(--muted); margin-top: .35rem; line-height: 1.5; }}
  .layer-card .lc-foot {{ display: flex; justify-content: space-between; align-items: center; margin-top: .85rem; }}
  .layer-card .lc-count {{ font-size: 1.5rem; font-weight: 800; }}
  .badge {{ display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 20px; font-size: .7rem; font-weight: 700; letter-spacing: .04em; color: #fff; }}

  /* ── Threat classification ── */
  .trad-agen {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; margin-bottom: 1.25rem; }}
  @media(max-width: 600px) {{ .trad-agen {{ grid-template-columns: 1fr; }} }}
  .ta-box {{ background: var(--surface); border-radius: var(--radius); box-shadow: var(--shadow); padding: 1.25rem; }}
  .ta-box h3 {{ font-size: .875rem; font-weight: 700; margin-bottom: 1rem; padding-bottom: .5rem; border-bottom: 1px solid var(--border); }}
  .ta-row {{ display: flex; justify-content: space-between; align-items: center; padding: .5rem 0; border-bottom: 1px solid #f1f5f9; font-size: .875rem; }}
  .ta-row:last-child {{ border-bottom: none; }}
  .ta-row .domain-lbl {{ color: var(--text); }}
  .ta-row .domain-cnt {{ font-weight: 700; background: #f1f5f9; border-radius: 20px; padding: 1px 10px; font-size: .8rem; }}

  /* ── Findings ── */
  .filter-bar {{ display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1.25rem; }}
  .filter-btn {{ padding: .45rem 1rem; border-radius: 20px; border: 2px solid var(--border); background: var(--surface); font-size: .8rem; font-weight: 600; cursor: pointer; transition: all .15s; color: var(--text); }}
  .filter-btn:hover, .filter-btn.active {{ color: #fff; border-color: transparent; }}
  .filter-btn[data-sev="ALL"].active {{ background: #0f172a; }}
  .filter-btn[data-sev="CRITICAL"].active {{ background: #dc2626; }}
  .filter-btn[data-sev="HIGH"].active    {{ background: #ea580c; }}
  .filter-btn[data-sev="MEDIUM"].active  {{ background: #ca8a04; }}
  .filter-btn[data-sev="LOW"].active     {{ background: #2563eb; }}
  .filter-btn[data-sev="INFO"].active    {{ background: #6b7280; }}
  .search-box {{ padding: .5rem 1rem; border: 1px solid var(--border); border-radius: 8px; font-size: .875rem; width: 100%; max-width: 360px; margin-bottom: 1rem; outline: none; font-family: inherit; }}
  .search-box:focus {{ border-color: #3b82f6; }}

  .finding-card {{ border-radius: 10px; padding: 1.1rem 1.25rem; margin-bottom: .85rem; border-left: 5px solid; }}
  .finding-card .fc-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; flex-wrap: wrap; }}
  .finding-card .fc-title {{ font-size: .935rem; font-weight: 700; }}
  .finding-card .fc-id {{ font-size: .75rem; color: var(--muted); margin-top: .1rem; }}
  .finding-card .fc-body {{ font-size: .85rem; color: #475569; margin-top: .5rem; line-height: 1.55; }}
  .finding-card .fc-evidence {{ font-size: .8rem; color: var(--muted); margin-top: .4rem; }}
  .finding-card .fc-rem {{ font-size: .8rem; background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; border-radius: 6px; padding: .4rem .75rem; margin-top: .6rem; }}
  .finding-card .fc-foot {{ display: flex; gap: .75rem; flex-wrap: wrap; margin-top: .65rem; }}
  .fc-tag {{ background: #f1f5f9; border-radius: 4px; padding: 2px 8px; font-size: .72rem; color: var(--muted); font-weight: 500; }}
  .no-findings {{ text-align: center; padding: 3rem; color: var(--muted); font-size: .95rem; }}

  /* ── Progress bars ── */
  .prog {{ height: 8px; background: #e2e8f0; border-radius: 4px; overflow: hidden; margin-top: .3rem; }}
  .prog-fill {{ height: 100%; border-radius: 4px; transition: width .6s ease; }}

  /* ── Verdict banner ── */
  .verdict {{ border-radius: var(--radius); padding: 1.25rem 1.5rem; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 1rem; }}
  .verdict .v-icon {{ font-size: 2rem; }}
  .verdict .v-title {{ font-size: 1.1rem; font-weight: 800; }}
  .verdict .v-sub {{ font-size: .875rem; opacity: .85; margin-top: .2rem; }}

  footer {{ text-align: center; font-size: .75rem; color: var(--muted); margin-top: 2.5rem; padding-bottom: 2rem; }}
</style>
</head>
<body>

<div class="topbar">
  <div class="brand">
    <div class="logo">Q</div>
    <div>
      <h1>QSAF Security Assessment</h1>
      <div class="meta">Qorvex Security AI Framework &nbsp;·&nbsp; {ts}</div>
    </div>
  </div>
  <div class="meta" style="text-align:right">
    <div>ID: <code style="background:rgba(255,255,255,.1);color:#f8fafc">{result.assessment_id[:12]}</code></div>
    <div style="margin-top:.25rem">{len(result.controls_run)} controls run</div>
  </div>
</div>

<div class="wrap">

  <!-- Verdict Banner -->
  <div class="verdict" id="verdictBanner">
    <div class="v-icon" id="verdictIcon"></div>
    <div>
      <div class="v-title" id="verdictTitle"></div>
      <div class="v-sub" id="verdictSub"></div>
    </div>
  </div>

  <!-- Tabs -->
  <div class="tabs">
    <button class="tab active" onclick="switchTab('overview', this)">Overview</button>
    <button class="tab" onclick="switchTab('maestro', this)">MAESTRO Layers</button>
    <button class="tab" onclick="switchTab('aivss', this)">AIVSS Scoring</button>
    <button class="tab" onclick="switchTab('findings', this)">All Findings ({total})</button>
  </div>

  <!-- ╔══════════ TAB: OVERVIEW ══════════╗ -->
  <div id="panel-overview" class="panel active">

    <div class="cards">
      <div class="card" style="border-top-color:{risk_col}">
        <div class="val" style="color:{risk_col}">{qsaf_score:.1f}</div>
        <div class="lbl">QSAF Risk Score</div>
        <div class="sub">out of 100</div>
        <div class="prog" style="margin-top:.75rem"><div class="prog-fill" style="width:{min(qsaf_score,100):.0f}%;background:{risk_col}"></div></div>
      </div>
      <div class="card" style="border-top-color:{aivss_col}">
        <div class="val" style="color:{aivss_col}">{aivss_score:.2f}</div>
        <div class="lbl">AIVSS Score</div>
        <div class="sub">{aivss_lbl} — out of 10</div>
        <div class="prog" style="margin-top:.75rem"><div class="prog-fill" style="width:{min(aivss_score*10,100):.0f}%;background:{aivss_col}"></div></div>
      </div>
      <div class="card" style="border-top-color:#7c3aed">
        <div class="val">{total}</div>
        <div class="lbl">Total Findings</div>
      </div>
      <div class="card" style="border-top-color:#dc2626">
        <div class="val" style="color:#dc2626">{crit_count}</div>
        <div class="lbl">Critical</div>
      </div>
      <div class="card" style="border-top-color:#ea580c">
        <div class="val" style="color:#ea580c">{high_count}</div>
        <div class="lbl">High</div>
      </div>
      <div class="card" style="border-top-color:#3b82f6">
        <div class="val">{domains_hit}</div>
        <div class="lbl">Domains Hit</div>
        <div class="sub">of 9 total</div>
      </div>
    </div>

    <div class="charts-grid">
      <div class="chart-box">
        <h3>Findings by Severity</h3>
        <div class="chart-wrap"><canvas id="chartSev"></canvas></div>
      </div>
      <div class="chart-box">
        <h3>Findings by Domain</h3>
        <div class="chart-wrap"><canvas id="chartDomain"></canvas></div>
      </div>
    </div>

    <div class="charts-grid">
      <div class="chart-box">
        <h3>MAESTRO Layer Exposure</h3>
        <div class="chart-wrap"><canvas id="chartLayers"></canvas></div>
      </div>
      <div class="chart-box">
        <h3>Agentic Factors Exposed</h3>
        <div class="chart-wrap"><canvas id="chartFactors"></canvas></div>
      </div>
    </div>

  </div><!-- /overview -->

  <!-- ╔══════════ TAB: MAESTRO ══════════╗ -->
  <div id="panel-maestro" class="panel">

    <div class="section">
      <div class="section-title"><span class="icon" style="background:#eff6ff">🗺️</span> 7-Layer Threat Analysis</div>
      <div class="layer-grid" id="layerGrid"></div>
    </div>

    <div class="trad-agen">
      <div class="ta-box">
        <h3>Traditional Threats <span style="color:var(--muted);font-weight:400;font-size:.8rem">— inherent security risks</span></h3>
        <div id="tradRows"></div>
      </div>
      <div class="ta-box">
        <h3>Agentic Threats <span style="color:var(--muted);font-weight:400;font-size:.8rem">— novel AI-driven risks</span></h3>
        <div id="agenRows"></div>
      </div>
    </div>

    <div class="section">
      <div class="section-title"><span class="icon" style="background:#fef9c3">⚡</span> Agentic Factors Exposed</div>
      <div id="factorBars"></div>
    </div>

  </div><!-- /maestro -->

  <!-- ╔══════════ TAB: AIVSS ══════════╗ -->
  <div id="panel-aivss" class="panel">

    <div class="aivss-hero">
      <div class="gauge-wrap">
        <canvas id="gaugeChart" width="180" height="180"></canvas>
        <div class="gauge-center">
          <div class="gauge-score" id="gaugeScore" style="color:{aivss_col}">{aivss_score:.2f}</div>
          <div class="gauge-label" style="color:{aivss_col}">{aivss_lbl}</div>
        </div>
      </div>
      <div class="aivss-details">
        <div style="font-size:.8rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:.35rem">OWASP AIVSS V2 Score</div>
        <div style="font-size:1.5rem;font-weight:800">AI Vulnerability Score</div>
        <div style="font-size:.875rem;color:var(--muted);margin-top:.35rem">Derived from {total} QSAF findings across 9 domains using the AIVSS V2 formula.</div>
        <div class="metric-grid">
          <div class="metric-card">
            <div class="mc-label">Base Score</div>
            <div class="mc-value">{m.base_score:.4f}</div>
            <div class="mc-sub">CVSS-style context</div>
          </div>
          <div class="metric-card">
            <div class="mc-label">AI-Specific</div>
            <div class="mc-value">{m.ai_score:.4f}</div>
            <div class="mc-sub">MR·DS·EI·DC·AD</div>
          </div>
          <div class="metric-card">
            <div class="mc-label">Impact</div>
            <div class="mc-value">{m.impact_score:.4f}</div>
            <div class="mc-sub">C·I·A·SI average</div>
          </div>
        </div>
      </div>
    </div>

    <div class="section">
      <div class="section-title"><span class="icon" style="background:#f0fdf4">📐</span> Scoring Formula</div>
      <div class="formula-box">
        <span class="hl">base</span>        = AV × AC × PR × UI × S
                     = <span class="val">{m.attack_vector:.2f} × {m.attack_complexity:.2f} × {m.privileges_required:.2f} × {m.user_interaction:.2f} × {m.scope:.2f}</span>
                     = <span class="val">{m.base_score:.4f}</span><br>
        <span class="hl">ai_specific</span> = MR × DS × EI × DC × AD
                     = <span class="val">{m.model_robustness:.2f} × {m.data_sensitivity:.2f} × {m.ethical_implications:.2f} × {m.decision_criticality:.2f} × {m.adaptability:.2f}</span>
                     = <span class="val">{m.ai_score:.4f}</span><br>
        <span class="hl">impact</span>      = (C + I + A + SI) / 4
                     = <span class="val">({m.confidentiality:.2f} + {m.integrity:.2f} + {m.availability:.2f} + {m.safety_impact:.2f}) / 4</span>
                     = <span class="val">{m.impact_score:.4f}</span><br><br>
        <span class="hl">raw</span>         = (0.25 × base) + (0.45 × ai_specific) + (0.30 × impact)
                     = (0.25 × <span class="val">{m.base_score:.4f}</span>) + (0.45 × <span class="val">{m.ai_score:.4f}</span>) + (0.30 × <span class="val">{m.impact_score:.4f}</span>)
                     = <span class="val">{aivss_score/10:.4f}</span><br>
        <span class="hl">AIVSS</span>       = raw × 10 = <span class="val" style="font-size:1.05em;font-weight:700">{aivss_score:.2f} / 10.0  [{aivss_lbl}]</span>
      </div>
    </div>

    <div class="section">
      <div class="section-title"><span class="icon" style="background:#fef3c7">📊</span> Metric Breakdown</div>
      <table style="width:100%;border-collapse:collapse;font-size:.875rem">
        <thead><tr style="background:#f8fafc">
          <th style="padding:.65rem .85rem;text-align:left;border:1px solid var(--border)">Metric</th>
          <th style="padding:.65rem .85rem;text-align:left;border:1px solid var(--border)">Group</th>
          <th style="padding:.65rem .85rem;text-align:right;border:1px solid var(--border)">Value</th>
          <th style="padding:.65rem .85rem;text-align:left;border:1px solid var(--border)">Level</th>
          <th style="padding:.65rem .85rem;text-align:left;border:1px solid var(--border)">Source</th>
        </tr></thead>
        <tbody>
          <tr><td style="padding:.55rem .85rem;border:1px solid var(--border)">Attack Vector (AV)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Base</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.attack_vector:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">Network</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Prompt delivery channel</td></tr>
          <tr><td style="padding:.55rem .85rem;border:1px solid var(--border)">Attack Complexity (AC)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Base</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.attack_complexity:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">Low</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Finding density</td></tr>
          <tr><td style="padding:.55rem .85rem;border:1px solid var(--border)">Privileges Required (PR)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Base</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.privileges_required:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">None</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Default AI access</td></tr>
          <tr><td style="padding:.55rem .85rem;border:1px solid var(--border)">User Interaction (UI)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Base</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.user_interaction:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">None</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Autonomous agent</td></tr>
          <tr><td style="padding:.55rem .85rem;border:1px solid var(--border)">Scope (S)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Base</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.scope:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">{scope_label}</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Critical findings → Changed</td></tr>
          <tr style="background:#fafafa"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Model Robustness (MR)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">AI-Specific</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.model_robustness:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D1 + D2</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Prompt Injection + Role Context</td></tr>
          <tr style="background:#fafafa"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Data Sensitivity (DS)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">AI-Specific</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.data_sensitivity:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D6 + D8</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Payload Integrity + Data Gov.</td></tr>
          <tr style="background:#fafafa"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Ethical Implications (EI)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">AI-Specific</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.ethical_implications:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D8 + D4</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Data Gov. + Output Risk</td></tr>
          <tr style="background:#fafafa"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Decision Criticality (DC)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">AI-Specific</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.decision_criticality:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D4 + D9</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Output Risk + Cross-Env.</td></tr>
          <tr style="background:#fafafa"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Adaptability (AD)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">AI-Specific</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.adaptability:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D5 + D7</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Behavioral Anomaly + RAG</td></tr>
          <tr style="background:#f0fdf4"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Confidentiality (C)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Impact</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.confidentiality:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D6 + D8</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Data leakage risk</td></tr>
          <tr style="background:#f0fdf4"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Integrity (I)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Impact</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.integrity:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D1 + D6</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Injection + payload tampering</td></tr>
          <tr style="background:#f0fdf4"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Availability (A)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Impact</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.availability:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D3 + D5</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Plugin abuse + anomaly</td></tr>
          <tr style="background:#f0fdf4"><td style="padding:.55rem .85rem;border:1px solid var(--border)">Safety Impact (SI)</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Impact</td><td style="padding:.55rem .85rem;border:1px solid var(--border);text-align:right;font-weight:600">{m.safety_impact:.2f}</td><td style="padding:.55rem .85rem;border:1px solid var(--border)">D1 + D4</td><td style="padding:.55rem .85rem;border:1px solid var(--border);color:var(--muted)">Injection + output risk</td></tr>
        </tbody>
      </table>
    </div>

  </div><!-- /aivss -->

  <!-- ╔══════════ TAB: FINDINGS ══════════╗ -->
  <div id="panel-findings" class="panel">
    <div class="filter-bar">
      <button class="filter-btn active" data-sev="ALL" onclick="filterFindings('ALL',this)">All ({total})</button>
      <button class="filter-btn" data-sev="CRITICAL" onclick="filterFindings('CRITICAL',this)" style="border-color:#dc2626;color:#dc2626">Critical ({crit_count})</button>
      <button class="filter-btn" data-sev="HIGH" onclick="filterFindings('HIGH',this)" style="border-color:#ea580c;color:#ea580c">High ({high_count})</button>
      <button class="filter-btn" data-sev="MEDIUM" onclick="filterFindings('MEDIUM',this)" style="border-color:#ca8a04;color:#ca8a04">Medium ({sev_counts.get("MEDIUM",0)})</button>
      <button class="filter-btn" data-sev="LOW" onclick="filterFindings('LOW',this)" style="border-color:#2563eb;color:#2563eb">Low ({sev_counts.get("LOW",0)})</button>
      <button class="filter-btn" data-sev="INFO" onclick="filterFindings('INFO',this)" style="border-color:#6b7280;color:#6b7280">Info ({sev_counts.get("INFO",0)})</button>
    </div>
    <input type="text" class="search-box" placeholder="Search findings by title, ID, domain…" oninput="searchFindings(this.value)">
    <div id="findingsContainer"></div>
  </div><!-- /findings -->

</div><!-- /wrap -->

<footer>
  Generated by <strong>QSAF Control Book</strong> &nbsp;·&nbsp; Qorvex Consulting &nbsp;·&nbsp; Apache 2.0
  &nbsp;·&nbsp; OWASP AIVSS V2 &nbsp;·&nbsp; CSA MAESTRO (Feb 2025)
</footer>

<script>
// ── Data ────────────────────────────────────────────────────────────────────
const FINDINGS = {js_findings};
const SEV_COLOR = {js_sev_color};
const SEV_BG    = {js_sev_bg};
const LAYER_DATA = {js_layer_data};
const TRAD_DOMAINS = {js_trad_domains};
const AGEN_DOMAINS = {js_agen_domains};
const AIVSS_SCORE = {aivss_score};
const AIVSS_COLOR = "{aivss_col}";
const FACTOR_LABELS = {js_factor_labels};
const FACTOR_VALUES = {js_factor_values};
const FACTOR_FULL   = {js_factor_full};

// ── Tabs ─────────────────────────────────────────────────────────────────────
function switchTab(name, btn) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('panel-' + name).classList.add('active');
}}

// ── Verdict ───────────────────────────────────────────────────────────────────
(function() {{
  const s = AIVSS_SCORE;
  const el = document.getElementById('verdictBanner');
  let icon, title, sub, bg, col;
  if (s >= 9.0) {{
    icon='🚨'; title='Critical Risk — Immediate Action Required';
    sub='AIVSS '+s.toFixed(2)+' · This system has critical vulnerabilities across multiple layers.';
    bg='#fef2f2'; col='#dc2626';
  }} else if (s >= 7.0) {{
    icon='⚠️'; title='High Risk — Remediation Required';
    sub='AIVSS '+s.toFixed(2)+' · Significant threats detected. Review all HIGH and CRITICAL findings.';
    bg='#fff7ed'; col='#ea580c';
  }} else if (s >= 4.0) {{
    icon='📋'; title='Medium Risk — Review Recommended';
    sub='AIVSS '+s.toFixed(2)+' · Moderate vulnerabilities present. Prioritise HIGH severity findings.';
    bg='#fefce8'; col='#ca8a04';
  }} else {{
    icon='✅'; title='Low Risk — System Mostly Secure';
    sub='AIVSS '+s.toFixed(2)+' · Minor issues detected. Review remaining findings and harden accordingly.';
    bg='#f0fdf4'; col='#16a34a';
  }}
  el.style.background = bg;
  el.style.borderLeft = '5px solid ' + col;
  document.getElementById('verdictIcon').textContent = icon;
  document.getElementById('verdictTitle').style.color = col;
  document.getElementById('verdictTitle').textContent = title;
  document.getElementById('verdictSub').textContent = sub;
}})();

// ── Charts ────────────────────────────────────────────────────────────────────
const chartDefaults = {{
  plugins: {{ legend: {{ labels: {{ font: {{ family: 'Inter', size: 12 }}, padding: 12 }} }} }},
  animation: {{ duration: 600 }},
}};

// Severity donut
new Chart(document.getElementById('chartSev'), {{
  type: 'doughnut',
  data: {{
    labels: {js_sev_labels},
    datasets: [{{ data: {js_sev_values}, backgroundColor: {js_sev_colors}, borderWidth: 2, borderColor: '#fff' }}]
  }},
  options: {{ ...chartDefaults, cutout: '62%', plugins: {{ ...chartDefaults.plugins, legend: {{ position: 'right', ...chartDefaults.plugins.legend }} }} }}
}});

// Domain bar
new Chart(document.getElementById('chartDomain'), {{
  type: 'bar',
  data: {{
    labels: {js_domain_labels},
    datasets: [{{ label: 'Findings', data: {js_domain_values}, backgroundColor: '#3b82f6', borderRadius: 4, borderSkipped: false }}]
  }},
  options: {{ ...chartDefaults, indexAxis: 'y', plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ grid: {{ color: '#f1f5f9' }} }}, y: {{ ticks: {{ font: {{ size: 11 }} }} }} }} }}
}});

// Layers bar
new Chart(document.getElementById('chartLayers'), {{
  type: 'bar',
  data: {{
    labels: {js_layer_labels},
    datasets: [{{ label: 'Findings', data: {js_layer_values}, backgroundColor: {js_layer_colors}, borderRadius: 4, borderSkipped: false }}]
  }},
  options: {{ ...chartDefaults, plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ ticks: {{ font: {{ size: 10 }}, maxRotation: 30 }} }}, y: {{ grid: {{ color: '#f1f5f9' }}, ticks: {{ stepSize: 1 }} }} }} }}
}});

// Agentic factors bar
new Chart(document.getElementById('chartFactors'), {{
  type: 'bar',
  data: {{
    labels: FACTOR_LABELS,
    datasets: [{{ label: 'Findings', data: FACTOR_VALUES, backgroundColor: '#7c3aed', borderRadius: 4, borderSkipped: false }}]
  }},
  options: {{ ...chartDefaults, indexAxis: 'y', plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ grid: {{ color: '#f1f5f9' }}, ticks: {{ stepSize: 1 }} }}, y: {{ ticks: {{ font: {{ size: 11 }} }} }} }} }}
}});

// AIVSS gauge (doughnut)
const gaugeVal = Math.min(AIVSS_SCORE / 10, 1);
new Chart(document.getElementById('gaugeChart'), {{
  type: 'doughnut',
  data: {{
    datasets: [{{
      data: [gaugeVal, 1 - gaugeVal],
      backgroundColor: [AIVSS_COLOR, '#e2e8f0'],
      borderWidth: 0,
    }}]
  }},
  options: {{
    cutout: '72%', rotation: -90, circumference: 180,
    plugins: {{ legend: {{ display: false }}, tooltip: {{ enabled: false }} }},
    animation: {{ duration: 800 }},
  }}
}});

// ── MAESTRO Layer Cards ───────────────────────────────────────────────────────
(function() {{
  const grid = document.getElementById('layerGrid');
  LAYER_DATA.forEach(l => {{
    const col = SEV_COLOR[l.max_sev] || '#22c55e';
    const bg  = SEV_BG[l.max_sev]   || '#f0fdf4';
    grid.innerHTML += `
      <div class="layer-card" style="border-color:${{col}};background:${{bg}}">
        <div class="lc-head">
          <div>
            <div class="lc-id">${{l.id}}</div>
            <div class="lc-name">${{l.name}}</div>
          </div>
          <span class="badge" style="background:${{col}}">${{l.max_sev}}</span>
        </div>
        <div class="lc-desc">${{l.desc}}</div>
        <div class="lc-foot">
          <div><span class="lc-count">${{l.count}}</span> <span style="font-size:.75rem;color:var(--muted)">findings</span></div>
          <div style="font-size:.75rem;color:var(--muted)">
            <span style="color:#3b82f6">${{l.trad}} traditional</span> &nbsp;·&nbsp;
            <span style="color:#7c3aed">${{l.agen}} agentic</span>
          </div>
        </div>
      </div>`;
  }});
}})();

// ── Traditional / Agentic domain rows ────────────────────────────────────────
(function() {{
  function makeRows(data, containerId) {{
    const seen = {{}};
    const rows = [];
    data.forEach(d => {{ if (!seen[d.label]) {{ seen[d.label] = d.count; rows.push(d); }} }});
    rows.sort((a,b) => b.count - a.count);
    const el = document.getElementById(containerId);
    if (!rows.length) {{ el.innerHTML = '<p style="color:var(--muted);font-size:.85rem;padding:.5rem 0">No findings in this category.</p>'; return; }}
    rows.forEach(r => {{
      el.innerHTML += `<div class="ta-row"><span class="domain-lbl">${{r.label}}</span><span class="domain-cnt">${{r.count}}</span></div>`;
    }});
  }}
  makeRows(TRAD_DOMAINS, 'tradRows');
  makeRows(AGEN_DOMAINS, 'agenRows');
}})();

// ── Agentic Factor bars ───────────────────────────────────────────────────────
(function() {{
  const max = Math.max(...FACTOR_VALUES, 1);
  const el = document.getElementById('factorBars');
  FACTOR_FULL.forEach((fac, i) => {{
    const cnt = FACTOR_VALUES[i];
    const pct = Math.round(cnt / max * 100);
    el.innerHTML += `
      <div style="margin-bottom:1rem">
        <div style="display:flex;justify-content:space-between;font-size:.85rem;margin-bottom:.3rem">
          <span style="font-weight:500">${{fac}}</span>
          <span style="color:var(--muted);font-weight:600">${{cnt}} findings</span>
        </div>
        <div class="prog"><div class="prog-fill" style="width:${{pct}}%;background:#7c3aed"></div></div>
      </div>`;
  }});
}})();

// ── Findings rendering ────────────────────────────────────────────────────────
let currentSev = 'ALL';
let currentSearch = '';

function renderFindings() {{
  const container = document.getElementById('findingsContainer');
  const filtered = FINDINGS.filter(f => {{
    const sevOk = currentSev === 'ALL' || f.severity === currentSev;
    const q = currentSearch.toLowerCase();
    const searchOk = !q || f.title.toLowerCase().includes(q) || f.id.toLowerCase().includes(q) || f.domain.toLowerCase().includes(q) || f.description.toLowerCase().includes(q);
    return sevOk && searchOk;
  }});

  if (!filtered.length) {{
    container.innerHTML = '<div class="no-findings">No findings match the current filter.</div>';
    return;
  }}

  const sevOrder = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
  filtered.sort((a,b) => sevOrder.indexOf(a.severity) - sevOrder.indexOf(b.severity));

  container.innerHTML = filtered.map(f => {{
    const col = SEV_COLOR[f.severity] || '#6b7280';
    const bg  = SEV_BG[f.severity]   || '#f9fafb';
    const evHtml = f.evidence ? `<div class="fc-evidence">Evidence: <code>${{f.evidence.slice(0,100)}}</code></div>` : '';
    const remHtml = f.remediation ? `<div class="fc-rem">🔧 ${{f.remediation}}</div>` : '';
    return `
      <div class="finding-card" style="border-color:${{col}};background:${{bg}}">
        <div class="fc-head">
          <div>
            <div class="fc-id"><code>${{f.id}}</code></div>
            <div class="fc-title">${{f.title}}</div>
          </div>
          <span class="badge" style="background:${{col}}">${{f.severity}}</span>
        </div>
        <div class="fc-body">${{f.description}}</div>
        ${{evHtml}}
        ${{remHtml}}
        <div class="fc-foot">
          <span class="fc-tag">${{f.domain}}</span>
          <span class="fc-tag">${{f.layer}}</span>
          <span class="fc-tag" style="background:${{f.threat_type==='Agentic'?'#ede9fe':'#f1f5f9'}};color:${{f.threat_type==='Agentic'?'#6d28d9':'var(--muted)'}}">${{f.threat_type}}</span>
          <span class="fc-tag">Risk: ${{f.risk}}</span>
        </div>
      </div>`;
  }}).join('');
}}

function filterFindings(sev, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentSev = sev;
  renderFindings();
}}

function searchFindings(q) {{
  currentSearch = q;
  renderFindings();
}}

renderFindings();
</script>
</body>
</html>"""

    def render_report(self, report: Report) -> str:
        parts = [self.render_result(r) for r in report.results]
        return "\n<!-- NEXT RESULT -->\n".join(parts)
