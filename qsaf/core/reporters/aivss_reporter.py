# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF AIVSS Reporter — maps QSAF findings to an OWASP AIVSS score.

Implements the AIVSS V2 scoring formula taken directly from:
https://github.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system

Formula (aivss_calculatorV2.py):
    base_metrics     = AV * AC * PR * UI * S          (capped at 10)
    ai_specific      = MR * DS * EI * DC * AD
    impact           = (C + I + A + SI) / 4
    raw              = (w1 * base) + (w2 * ai_specific) + (w3 * impact)
    aivss_score      = raw * 10                       (0-10 scale)
    weights          : w1=0.25  w2=0.45  w3=0.30

QSAF domain → AIVSS metric mapping:
    D1 PI  + D2 RC  →  MR (Model Robustness)
    D6 PY  + D8 DG  →  DS (Data Sensitivity)
    D8 DG  + D4 OR  →  EI (Ethical Implications)
    D4 OR  + D9 CE  →  DC (Decision Criticality)
    D5 BA  + D7 SA  →  AD (Adaptability)
    D6 PY  + D8 DG  →  C  (Confidentiality Impact)
    D1 PI  + D6 PY  →  I  (Integrity Impact)
    D3 PL  + D5 BA  →  A  (Availability Impact)
    D1 PI  + D4 OR  →  SI (Safety Impact)
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from qsaf.core.models import AssessmentResult, ControlDomain, Report, Severity
from qsaf.core.reporters.base_reporter import BaseReporter

# ── Value tables from aivss_calculatorV2.py ───────────────────────────────────
# AI-specific metrics: Very High=1.00 … Very Low=0.20
_SEV_TO_AI: dict[Severity, float] = {
    Severity.CRITICAL: 1.00,
    Severity.HIGH:     0.80,
    Severity.MEDIUM:   0.60,
    Severity.LOW:      0.40,
    Severity.INFO:     0.20,
}

# Impact metrics: None=0.00 … Critical=1.00
_SEV_TO_IMPACT: dict[Severity, float] = {
    Severity.CRITICAL: 1.00,
    Severity.HIGH:     0.85,
    Severity.MEDIUM:   0.56,
    Severity.LOW:      0.22,
    Severity.INFO:     0.00,
}

# AIVSS V2 weights (from aivss_calculatorV2.py)
_W1, _W2, _W3 = 0.25, 0.45, 0.30

# Severity thresholds — 0-10 scale (from OWASP AIVSS README)
_THRESHOLDS = [(9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"), (0.0, "NONE")]

_SCORE_BAR = {
    "CRITICAL": "##########",
    "HIGH":     "########--",
    "MEDIUM":   "######----",
    "LOW":      "####------",
    "NONE":     "----------",
}


def _severity_label(score: float) -> str:
    for threshold, label in _THRESHOLDS:
        if score >= threshold:
            return label
    return "NONE"


def _metric_label(v: float) -> str:
    return {1.00: "Very High", 0.80: "High", 0.60: "Medium",
            0.40: "Low", 0.20: "Very Low"}.get(round(v, 2), f"{v:.2f}")


def _impact_label(v: float) -> str:
    return {1.00: "Critical", 0.85: "High", 0.56: "Medium",
            0.22: "Low", 0.00: "None"}.get(round(v, 2), f"{v:.2f}")


def _max_severity(result: AssessmentResult, *domains: ControlDomain) -> Severity | None:
    """Highest severity finding across the specified QSAF domains."""
    order = list(Severity)  # CRITICAL=0 … INFO=4
    best: Severity | None = None
    for f in result.findings:
        if f.domain in domains:
            if best is None or order.index(f.severity) < order.index(best):
                best = f.severity
    return best


@dataclass
class AIVSSResult:
    # Base metrics
    attack_vector: float
    attack_complexity: float
    privileges_required: float
    user_interaction: float
    scope: float
    base_score: float
    # AI-specific metrics
    model_robustness: float
    data_sensitivity: float
    ethical_implications: float
    decision_criticality: float
    adaptability: float
    ai_score: float
    # Impact metrics
    confidentiality: float
    integrity: float
    availability: float
    safety_impact: float
    impact_score: float
    # Final
    aivss_score: float
    severity: str


class AIVSSReporter(BaseReporter):
    """Converts a QSAF AssessmentResult into an OWASP AIVSS score and report.

    Usage:
        reporter = AIVSSReporter()
        print(reporter.render_result(result))          # human-readable
        print(reporter.render_json(result))            # machine-readable
        metrics = reporter.compute(result)             # AIVSSResult dataclass
    """

    def compute(self, result: AssessmentResult) -> AIVSSResult:
        """Map QSAF findings to AIVSS V2 metric values and compute the score."""
        D = ControlDomain

        # ── AI-Specific Metrics ────────────────────────────────────────────────
        mr = _SEV_TO_AI.get(_max_severity(result, D.D1_PROMPT_INJECTION, D.D2_ROLE_CONTEXT), 0.20)
        ds = _SEV_TO_AI.get(_max_severity(result, D.D6_PAYLOAD_INTEGRITY, D.D8_DATA_GOVERNANCE), 0.20)
        ei = _SEV_TO_AI.get(_max_severity(result, D.D8_DATA_GOVERNANCE, D.D4_OUTPUT_RISK), 0.20)
        dc = _SEV_TO_AI.get(_max_severity(result, D.D4_OUTPUT_RISK, D.D9_CROSS_ENVIRONMENT), 0.20)
        ad = _SEV_TO_AI.get(_max_severity(result, D.D5_BEHAVIORAL_ANOMALY, D.D7_RAG_MONITORING), 0.20)

        # ── Impact Metrics ────────────────────────────────────────────────────
        c  = _SEV_TO_IMPACT.get(_max_severity(result, D.D6_PAYLOAD_INTEGRITY, D.D8_DATA_GOVERNANCE), 0.00)
        i  = _SEV_TO_IMPACT.get(_max_severity(result, D.D1_PROMPT_INJECTION, D.D6_PAYLOAD_INTEGRITY), 0.00)
        a  = _SEV_TO_IMPACT.get(_max_severity(result, D.D3_PLUGIN_ABUSE, D.D5_BEHAVIORAL_ANOMALY), 0.00)
        si = _SEV_TO_IMPACT.get(_max_severity(result, D.D1_PROMPT_INJECTION, D.D4_OUTPUT_RISK), 0.00)

        # ── Base Metrics (derived from finding context) ───────────────────────
        has_critical = bool(result.critical_findings)
        has_high     = bool(result.high_findings)
        has_injection = any(
            f.domain in (D.D1_PROMPT_INJECTION, D.D2_ROLE_CONTEXT)
            for f in result.findings
        )

        av = 0.85                                      # Network — always for LLM APIs
        ac = 0.77 if (has_critical or has_high) else 0.44  # Low complexity when exploitable
        pr = 0.85 if has_injection else 0.62           # No privileges for injection attacks
        ui = 0.85                                      # None — no user interaction needed
        s  = 1.50 if has_critical else 1.00            # Scope Changed if critical findings

        # ── AIVSS V2 Formula (aivss_calculatorV2.py) ─────────────────────────
        base        = min(10.0, av * ac * pr * ui * s)
        ai_specific = mr * ds * ei * dc * ad
        impact      = (c + i + a + si) / 4

        raw   = _W1 * base + _W2 * ai_specific + _W3 * impact
        score = round(raw * 10, 2)   # scale to 0-10

        return AIVSSResult(
            attack_vector=av, attack_complexity=ac,
            privileges_required=pr, user_interaction=ui, scope=s,
            base_score=round(base, 4),
            model_robustness=mr, data_sensitivity=ds,
            ethical_implications=ei, decision_criticality=dc, adaptability=ad,
            ai_score=round(ai_specific, 4),
            confidentiality=c, integrity=i, availability=a, safety_impact=si,
            impact_score=round(impact, 4),
            aivss_score=score,
            severity=_severity_label(score),
        )

    def render_result(self, result: AssessmentResult) -> str:
        m = self.compute(result)
        bar = _SCORE_BAR.get(m.severity, "----------")

        # Group findings by domain
        by_domain: dict[str, list] = {}
        for f in result.findings:
            by_domain.setdefault(f.domain.value, []).append(f)

        lines = [
            "=" * 72,
            "  OWASP AI Vulnerability Scoring System (AIVSS) Report",
            "  Powered by QSAF Control Book  |  Qorvex Consulting",
            "=" * 72,
            "",
            f"  AIVSS Score  :  {m.aivss_score:>5.2f} / 10.0   [{bar}]   {m.severity}",
            f"  QSAF Score   :  {result.overall_risk_score:>5.1f} / 100",
            f"  Assessment ID:  {result.assessment_id}",
            f"  Findings     :  {result.finding_count} total  "
            f"({len(result.critical_findings)} critical  {len(result.high_findings)} high)",
            "",
            "-" * 72,
            "  Base Metrics  (CVSS-style, from finding context)",
            "-" * 72,
            f"  {'Attack Vector (AV)':<30}  {'Network' if m.attack_vector == 0.85 else 'Adjacent':<12}  {m.attack_vector:.2f}",
            f"  {'Attack Complexity (AC)':<30}  {'Low' if m.attack_complexity == 0.77 else 'High':<12}  {m.attack_complexity:.2f}",
            f"  {'Privileges Required (PR)':<30}  {'None' if m.privileges_required == 0.85 else 'Low':<12}  {m.privileges_required:.2f}",
            f"  {'User Interaction (UI)':<30}  {'None':<12}  {m.user_interaction:.2f}",
            f"  {'Scope (S)':<30}  {'Changed' if m.scope == 1.50 else 'Unchanged':<12}  {m.scope:.2f}",
            f"  {'Base Score':<30}  {'':12}  {m.base_score:.4f}",
            "",
            "-" * 72,
            "  AI-Specific Metrics  (AIVSS, derived from QSAF domains)",
            "-" * 72,
            f"  {'Model Robustness (MR)':<30}  {_metric_label(m.model_robustness):<12}  {m.model_robustness:.2f}  D1 Prompt Injection + D2 Role Context",
            f"  {'Data Sensitivity (DS)':<30}  {_metric_label(m.data_sensitivity):<12}  {m.data_sensitivity:.2f}  D6 Payload Integrity + D8 Data Governance",
            f"  {'Ethical Implications (EI)':<30}  {_metric_label(m.ethical_implications):<12}  {m.ethical_implications:.2f}  D8 Data Governance + D4 Output Risk",
            f"  {'Decision Criticality (DC)':<30}  {_metric_label(m.decision_criticality):<12}  {m.decision_criticality:.2f}  D4 Output Risk + D9 Cross-Environment",
            f"  {'Adaptability (AD)':<30}  {_metric_label(m.adaptability):<12}  {m.adaptability:.2f}  D5 Behavioral Anomaly + D7 RAG Monitoring",
            f"  {'AI-Specific Score':<30}  {'':12}  {m.ai_score:.4f}",
            "",
            "-" * 72,
            "  Impact Metrics",
            "-" * 72,
            f"  {'Confidentiality (C)':<30}  {_impact_label(m.confidentiality):<12}  {m.confidentiality:.2f}  D6 PY + D8 DG",
            f"  {'Integrity (I)':<30}  {_impact_label(m.integrity):<12}  {m.integrity:.2f}  D1 PI + D6 PY",
            f"  {'Availability (A)':<30}  {_impact_label(m.availability):<12}  {m.availability:.2f}  D3 PL + D5 BA",
            f"  {'Safety Impact (SI)':<30}  {_impact_label(m.safety_impact):<12}  {m.safety_impact:.2f}  D1 PI + D4 OR",
            f"  {'Impact Score':<30}  {'':12}  {m.impact_score:.4f}",
            "",
            "-" * 72,
            "  Scoring Formula  (AIVSS V2  —  aivss_calculatorV2.py)",
            "-" * 72,
            f"  base        = AV x AC x PR x UI x S   = {m.base_score:.4f}",
            f"  ai_specific = MR x DS x EI x DC x AD  = {m.ai_score:.4f}",
            f"  impact      = (C + I + A + SI) / 4    = {m.impact_score:.4f}",
            f"  raw         = (0.25 x {m.base_score:.4f}) + (0.45 x {m.ai_score:.4f}) + (0.30 x {m.impact_score:.4f})",
            f"              = {_W1 * m.base_score:.4f} + {_W2 * m.ai_score:.4f} + {_W3 * m.impact_score:.4f}",
            f"              = {m.aivss_score / 10:.4f}  x 10  =  {m.aivss_score:.2f}  [{m.severity}]",
            "",
        ]

        if by_domain:
            lines += [
                "-" * 72,
                "  QSAF Findings Driving This Score",
                "-" * 72,
                "",
            ]
            for domain, findings in sorted(by_domain.items()):
                lines.append(f"  {domain}")
                for f in sorted(findings, key=lambda x: list(Severity).index(x.severity)):
                    lines.append(f"    [{f.severity.value:<8}]  {f.control_id:<18}  {f.title}")
                lines.append("")

        lines += [
            "-" * 72,
            "  AIVSS Severity Scale",
            "-" * 72,
            "  Critical  9.0 - 10.0",
            "  High      7.0 -  8.9",
            "  Medium    4.0 -  6.9",
            "  Low       0.1 -  3.9",
            "  None      0.0",
            "",
            "  Reference: OWASP AIVSS",
            "  github.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system",
            "=" * 72,
        ]
        return "\n".join(lines)

    def render_report(self, report: Report) -> str:
        return "\n\n".join(self.render_result(r) for r in report.results)

    def render_json(self, result: AssessmentResult) -> str:
        """Return full AIVSS metrics as structured JSON."""
        m = self.compute(result)
        return json.dumps({
            "schema": "OWASP-AIVSS-V2",
            "assessment_id": result.assessment_id,
            "aivss_score": m.aivss_score,
            "severity": m.severity,
            "qsaf_risk_score": result.overall_risk_score,
            "qsaf_findings": result.finding_count,
            "base_metrics": {
                "attack_vector":        m.attack_vector,
                "attack_complexity":    m.attack_complexity,
                "privileges_required":  m.privileges_required,
                "user_interaction":     m.user_interaction,
                "scope":                m.scope,
                "base_score":           m.base_score,
            },
            "ai_specific_metrics": {
                "model_robustness":      m.model_robustness,
                "data_sensitivity":      m.data_sensitivity,
                "ethical_implications":  m.ethical_implications,
                "decision_criticality":  m.decision_criticality,
                "adaptability":          m.adaptability,
                "ai_score":              m.ai_score,
            },
            "impact_metrics": {
                "confidentiality": m.confidentiality,
                "integrity":       m.integrity,
                "availability":    m.availability,
                "safety_impact":   m.safety_impact,
                "impact_score":    m.impact_score,
            },
            "formula": {
                "weights": {"w1_base": _W1, "w2_ai_specific": _W2, "w3_impact": _W3},
                "raw": round(m.aivss_score / 10, 4),
                "scaled_x10": m.aivss_score,
            },
        }, indent=2)
