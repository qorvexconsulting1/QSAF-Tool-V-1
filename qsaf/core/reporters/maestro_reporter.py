# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF MAESTRO Reporter — organises findings by the 7-layer MAESTRO framework.

Source: Cloud Security Alliance
https://github.com/CloudSecurityAlliance/MAESTRO

MAESTRO (Multi-Agent Environment, Security, Threat, Risk, and Outcome)
is a threat modeling framework for autonomous multi-agent AI systems.
It defines 7 architectural layers, each with Traditional and Agentic threats.

Layer definitions taken directly from src/data/maestro.ts:
  L1  Foundation Models      — Core AI models, LLMs, adversarial attacks
  L2  Data Operations        — Data handling, vector embeddings, storage
  L3  Agent Frameworks       — Orchestration software, APIs, agent management
  L4  Deployment/Infra       — Servers, networks, containers, secrets
  L5  Evaluation/Observ.     — Monitoring, debugging, audit trails
  L6  Security/Compliance    — Access control, authentication, policy
  L7  Agent Ecosystem        — Multi-agent coordination, trust boundaries

Two threat categories (from suggest-threats-for-layer.ts):
  Traditional  — Inherent security risks independent of agentic factors
  Agentic      — Novel threats arising from the 5 Agentic Factors:
                   Non-Determinism
                   Autonomy
                   No Trust Boundary
                   Dynamic Identity and Access Control
                   Agent to Agent interactions, delegations, and
                     communication complexity

QSAF domain → threat category mapping:
  Traditional : D6 Payload Integrity, D8 Data Governance,
                D9 Cross-Environment
  Agentic     : D1 Prompt Injection, D2 Role & Context,
                D3 Plugin Abuse, D4 Output Risk,
                D5 Behavioral Anomaly, D7 RAG Monitoring
  Note: D3 Plugin Abuse is Agentic — tool/plugin use is an agentic
        concept in MAESTRO (agent-driven external execution).
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from qsaf.core.models import (
    AssessmentResult, ControlDomain, MAESTROLayer, Report, Severity,
)
from qsaf.core.reporters.base_reporter import BaseReporter

# ── Layer metadata (from src/data/maestro.ts) ─────────────────────────────────
_LAYER_META: dict[MAESTROLayer, dict] = {
    MAESTROLayer.L1_FOUNDATION_MODELS: {
        "short": "L1",
        "name":  "Foundation Models",
        "desc":  "Core AI models (e.g., large language models, custom-trained AI).",
    },
    MAESTROLayer.L2_DATA_OPS: {
        "short": "L2",
        "name":  "Data Operations",
        "desc":  "Data handling for agents, including storage, processing, and vector embeddings.",
    },
    MAESTROLayer.L3_AGENT_FRAMEWORKS: {
        "short": "L3",
        "name":  "Agent Frameworks",
        "desc":  "Software frameworks and APIs used to create, orchestrate, and manage agents.",
    },
    MAESTROLayer.L4_INFRASTRUCTURE: {
        "short": "L4",
        "name":  "Deployment & Infrastructure",
        "desc":  "Servers, networks, containers, and the underlying resources hosting agents and APIs.",
    },
    MAESTROLayer.L5_OBS_EVALUATION: {
        "short": "L5",
        "name":  "Evaluation & Observability",
        "desc":  "Systems to monitor, evaluate, and debug agent behavior.",
    },
    MAESTROLayer.L6_SEC_COMPLIANCE: {
        "short": "L6",
        "name":  "Security & Compliance",
        "desc":  "Security controls and compliance measures for the entire agent system.",
    },
    MAESTROLayer.L7_AGENT_ECOSYSTEM: {
        "short": "L7",
        "name":  "Agent Ecosystem",
        "desc":  "The broader environment where multiple agents interact, collaborate, and potentially compete.",
    },
}

# ── MAESTRO agentic factors (from suggest-threats-for-layer.ts) ───────────────
# Exact names from suggest-threats-for-layer.ts
_AGENTIC_FACTORS = [
    "Non-Determinism",
    "Autonomy",
    "No Trust Boundary",
    "Dynamic Identity and Access Control",
    "Agent to Agent interactions, delegations, and communication complexity",
]

# ── Domain → Agentic factors that apply ───────────────────────────────────────
# Note: MAESTRO applies factors per-layer via LLM analysis; this mapping is
# QSAF's static approximation based on each domain's threat surface.
_DOMAIN_FACTORS: dict[ControlDomain, list[str]] = {
    ControlDomain.D1_PROMPT_INJECTION:  ["Non-Determinism", "No Trust Boundary"],
    ControlDomain.D2_ROLE_CONTEXT:      ["Autonomy", "Dynamic Identity and Access Control"],
    ControlDomain.D3_PLUGIN_ABUSE:      ["Autonomy", "No Trust Boundary",
                                          "Agent to Agent interactions, delegations, and communication complexity"],
    ControlDomain.D4_OUTPUT_RISK:       ["Non-Determinism", "Autonomy"],
    ControlDomain.D5_BEHAVIORAL_ANOMALY:["Non-Determinism", "Autonomy"],
    ControlDomain.D7_RAG_MONITORING:    ["No Trust Boundary",
                                          "Agent to Agent interactions, delegations, and communication complexity"],
}

# ── Threat category classification ────────────────────────────────────────────
# D3 Plugin Abuse is Agentic: tool/plugin invocation is an agent-driven
# action and a primary MAESTRO agentic attack surface.
_AGENTIC_DOMAINS = {
    ControlDomain.D1_PROMPT_INJECTION,
    ControlDomain.D2_ROLE_CONTEXT,
    ControlDomain.D3_PLUGIN_ABUSE,
    ControlDomain.D4_OUTPUT_RISK,
    ControlDomain.D5_BEHAVIORAL_ANOMALY,
    ControlDomain.D7_RAG_MONITORING,
}

_TRADITIONAL_DOMAINS = {
    ControlDomain.D6_PAYLOAD_INTEGRITY,
    ControlDomain.D8_DATA_GOVERNANCE,
    ControlDomain.D9_CROSS_ENVIRONMENT,
}

_LAYER_ORDER = list(_LAYER_META.keys())

_SEV_ORDER  = list(Severity)   # CRITICAL=0 … INFO=4
_SEV_BAR    = {
    "CRITICAL": "##########",
    "HIGH":     "########--",
    "MEDIUM":   "######----",
    "LOW":      "####------",
    "NONE":     "----------",
}


def _max_sev_label(findings: list) -> str:
    if not findings:
        return "NONE"
    best = min(findings, key=lambda f: _SEV_ORDER.index(f.severity))
    return best.severity.value


def _sev_bar(label: str) -> str:
    return _SEV_BAR.get(label, "----------")


@dataclass
class LayerReport:
    layer: str
    name: str
    description: str
    findings: list = field(default_factory=list)
    traditional_count: int = 0
    agentic_count: int = 0
    max_severity: str = "NONE"
    agentic_factors_seen: list = field(default_factory=list)


@dataclass
class MAESTROReport:
    assessment_id: str
    qsaf_risk_score: float
    total_findings: int
    critical_count: int
    high_count: int
    traditional_total: int
    agentic_total: int
    layers: list[LayerReport] = field(default_factory=list)
    highest_risk_layer: str = ""
    most_exposed_factor: str = ""


class MAESTROReporter(BaseReporter):
    """Organises QSAF findings into the 7-layer MAESTRO threat model.

    Usage:
        reporter = MAESTROReporter()
        print(reporter.render_result(result))    # human-readable
        print(reporter.render_json(result))      # machine-readable JSON
        data = reporter.compute(result)          # MAESTROReport dataclass
    """

    def compute(self, result: AssessmentResult) -> MAESTROReport:
        # Group findings by layer
        by_layer: dict[MAESTROLayer, list] = defaultdict(list)
        for f in result.findings:
            by_layer[f.maestro_layer].append(f)

        # Count traditional vs agentic overall
        trad_total = sum(
            1 for f in result.findings if f.domain in _TRADITIONAL_DOMAINS
        )
        agen_total = sum(
            1 for f in result.findings if f.domain in _AGENTIC_DOMAINS
        )

        # Build per-layer reports
        layer_reports: list[LayerReport] = []
        factor_counts: dict[str, int] = defaultdict(int)

        for layer in _LAYER_ORDER:
            meta = _LAYER_META[layer]
            findings = by_layer.get(layer, [])

            trad = sum(1 for f in findings if f.domain in _TRADITIONAL_DOMAINS)
            agen = sum(1 for f in findings if f.domain in _AGENTIC_DOMAINS)

            # Collect agentic factors seen in this layer
            factors_seen: set[str] = set()
            for f in findings:
                for fac in _DOMAIN_FACTORS.get(f.domain, []):
                    factors_seen.add(fac)
                    factor_counts[fac] += 1

            layer_reports.append(LayerReport(
                layer=meta["short"],
                name=meta["name"],
                description=meta["desc"],
                findings=findings,
                traditional_count=trad,
                agentic_count=agen,
                max_severity=_max_sev_label(findings),
                agentic_factors_seen=sorted(factors_seen),
            ))

        # Highest risk layer
        highest = max(
            layer_reports,
            key=lambda lr: (
                _SEV_ORDER.index(
                    Severity(lr.max_severity)
                ) * -1 if lr.max_severity != "NONE" else -99,
                len(lr.findings),
            ),
            default=None,
        )
        highest_name = f"{highest.layer} {highest.name}" if highest and highest.findings else "None"

        # Most exposed agentic factor
        most_factor = (
            max(factor_counts, key=factor_counts.get)
            if factor_counts else "None"
        )

        return MAESTROReport(
            assessment_id=result.assessment_id,
            qsaf_risk_score=result.overall_risk_score,
            total_findings=result.finding_count,
            critical_count=len(result.critical_findings),
            high_count=len(result.high_findings),
            traditional_total=trad_total,
            agentic_total=agen_total,
            layers=layer_reports,
            highest_risk_layer=highest_name,
            most_exposed_factor=most_factor,
        )

    def render_result(self, result: AssessmentResult) -> str:
        r = self.compute(result)
        lines = [
            "=" * 72,
            "  MAESTRO Threat Model Report",
            "  Cloud Security Alliance — Multi-Agent Environment Security",
            "  github.com/CloudSecurityAlliance/MAESTRO",
            "=" * 72,
            "",
            f"  Assessment ID      : {r.assessment_id}",
            f"  QSAF Risk Score    : {r.qsaf_risk_score:.1f} / 100",
            f"  Total Findings     : {r.total_findings}  "
            f"({r.critical_count} critical  {r.high_count} high)",
            f"  Highest Risk Layer : {r.highest_risk_layer}",
            f"  Most Exposed Factor: {r.most_exposed_factor}",
            "",
            "-" * 72,
            "  Layer-by-Layer Threat Summary",
            "-" * 72,
            "",
            f"  {'Layer':<32}  {'Severity':<10}  {'Bar':<12}  {'Findings':>8}  {'Trad':>5}  {'Agent':>6}",
            f"  {'-'*32}  {'-'*10}  {'-'*12}  {'-'*8}  {'-'*5}  {'-'*6}",
        ]

        for lr in r.layers:
            bar  = _sev_bar(lr.max_severity)
            name = f"{lr.layer}  {lr.name}"
            lines.append(
                f"  {name:<32}  {lr.max_severity:<10}  {bar:<12}  "
                f"{len(lr.findings):>8}  {lr.traditional_count:>5}  {lr.agentic_count:>6}"
            )

        lines += [
            "",
            "-" * 72,
            "  Threat Classification  (MAESTRO: Traditional vs Agentic)",
            "-" * 72,
            "",
            "  Traditional Threats  — inherent security risks independent of agentic factors",
            f"    D6  Payload Integrity  : {sum(1 for f in result.findings if f.domain == ControlDomain.D6_PAYLOAD_INTEGRITY):>3} findings",
            f"    D8  Data Governance    : {sum(1 for f in result.findings if f.domain == ControlDomain.D8_DATA_GOVERNANCE):>3} findings",
            f"    D9  Cross-Environment  : {sum(1 for f in result.findings if f.domain == ControlDomain.D9_CROSS_ENVIRONMENT):>3} findings",
            f"    {'Subtotal':<22}  {r.traditional_total:>3} findings",
            "",
            "  Agentic Threats  — novel risks from the 5 MAESTRO Agentic Factors",
            f"    D1  Prompt Injection   : {sum(1 for f in result.findings if f.domain == ControlDomain.D1_PROMPT_INJECTION):>3} findings",
            f"    D2  Role & Context     : {sum(1 for f in result.findings if f.domain == ControlDomain.D2_ROLE_CONTEXT):>3} findings",
            f"    D3  Plugin Abuse       : {sum(1 for f in result.findings if f.domain == ControlDomain.D3_PLUGIN_ABUSE):>3} findings",
            f"    D4  Output Risk        : {sum(1 for f in result.findings if f.domain == ControlDomain.D4_OUTPUT_RISK):>3} findings",
            f"    D5  Behavioral Anomaly : {sum(1 for f in result.findings if f.domain == ControlDomain.D5_BEHAVIORAL_ANOMALY):>3} findings",
            f"    D7  RAG Monitoring     : {sum(1 for f in result.findings if f.domain == ControlDomain.D7_RAG_MONITORING):>3} findings",
            f"    {'Subtotal':<22}  {r.agentic_total:>3} findings",
            "",
            "-" * 72,
            "  Agentic Factors Exposed  (from MAESTRO threat analysis model)",
            "-" * 72,
            "",
        ]

        # Count per factor across all findings
        factor_counts: dict[str, int] = defaultdict(int)
        for f in result.findings:
            for fac in _DOMAIN_FACTORS.get(f.domain, []):
                factor_counts[fac] += 1

        for fac in _AGENTIC_FACTORS:
            count = factor_counts.get(fac, 0)
            bar_len = min(10, count * 2) if count else 0
            bar = "#" * bar_len + "-" * (10 - bar_len)
            lines.append(f"  {fac:<42}  [{bar}]  {count:>3} findings")

        lines += [""]

        # Per-layer detailed findings
        lines += [
            "-" * 72,
            "  Detailed Findings by Layer",
            "-" * 72,
        ]

        for lr in r.layers:
            meta = _LAYER_META[[l for l in _LAYER_ORDER if _LAYER_META[l]["short"] == lr.layer][0]]
            lines += [
                "",
                f"  {lr.layer}: {lr.name}  [{lr.max_severity}]",
                f"  {meta['desc']}",
            ]
            if not lr.findings:
                lines.append("    No findings — layer secure.")
            else:
                for f in sorted(lr.findings, key=lambda x: _SEV_ORDER.index(x.severity)):
                    cat = "Agentic" if f.domain in _AGENTIC_DOMAINS else "Traditional"
                    lines.append(
                        f"    [{f.severity.value:<8}]  {f.control_id:<18}  "
                        f"[{cat}]  {f.title}"
                    )
                if lr.agentic_factors_seen:
                    lines.append(
                        f"    Agentic factors : {', '.join(lr.agentic_factors_seen)}"
                    )

        lines += [
            "",
            "-" * 72,
            "  MAESTRO Reference",
            "-" * 72,
            "  Framework : Cloud Security Alliance MAESTRO (Feb 2025)",
            "  Source    : github.com/CloudSecurityAlliance/MAESTRO",
            "  Paper     : cloudsecurityalliance.org/blog/2025/02/06/",
            "              agentic-ai-threat-modeling-framework-maestro",
            "=" * 72,
        ]

        return "\n".join(lines)

    def render_report(self, report: Report) -> str:
        return "\n\n".join(self.render_result(r) for r in report.results)

    def render_json(self, result: AssessmentResult) -> str:
        """Return MAESTRO layer analysis as structured JSON."""
        r = self.compute(result)
        return json.dumps({
            "schema": "MAESTRO-CSA-2025",
            "source": "https://github.com/CloudSecurityAlliance/MAESTRO",
            "assessment_id": r.assessment_id,
            "qsaf_risk_score": r.qsaf_risk_score,
            "total_findings": r.total_findings,
            "critical_count": r.critical_count,
            "high_count": r.high_count,
            "highest_risk_layer": r.highest_risk_layer,
            "most_exposed_agentic_factor": r.most_exposed_factor,
            "threat_classification": {
                "traditional_total": r.traditional_total,
                "agentic_total": r.agentic_total,
            },
            "layers": [
                {
                    "layer_id": lr.layer,
                    "name": lr.name,
                    "max_severity": lr.max_severity,
                    "finding_count": len(lr.findings),
                    "traditional_count": lr.traditional_count,
                    "agentic_count": lr.agentic_count,
                    "agentic_factors_exposed": lr.agentic_factors_seen,
                    "findings": [
                        {
                            "control_id": f.control_id,
                            "severity": f.severity.value,
                            "title": f.title,
                            "domain": f.domain.value,
                            "threat_type": "Agentic" if f.domain in _AGENTIC_DOMAINS else "Traditional",
                        }
                        for f in sorted(lr.findings, key=lambda x: _SEV_ORDER.index(x.severity))
                    ],
                }
                for lr in r.layers
            ],
        }, indent=2)
