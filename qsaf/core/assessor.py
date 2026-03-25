# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""
QSAF Assessor — two-phase orchestration engine.

Phase 1: Auditable controls (synchronous, deterministic)
Phase 2: Real-Time + Hybrid controls (enriched with Phase 1 context)
"""

from __future__ import annotations

import logging
import time

from qsaf.core.control_factory import build_auditable_controls, build_hybrid_controls, build_realtime_controls
from qsaf.core.models import AssessmentResult, AssessmentTarget, ControlFinding, Severity
from qsaf.core.policy import ControlPolicy

logger = logging.getLogger(__name__)


class Assessor:
    """Orchestrates the two-phase QSAF assessment pipeline."""

    def __init__(self, policy: ControlPolicy | None = None) -> None:
        self.policy = policy or ControlPolicy.default()
        self._auditable = build_auditable_controls()
        self._realtime = build_realtime_controls()
        self._hybrid = build_hybrid_controls()
        logger.info(
            "Assessor ready: %d auditable, %d real-time, %d hybrid controls.",
            len(self._auditable),
            len(self._realtime),
            len(self._hybrid),
        )

    def run(self, target: AssessmentTarget) -> AssessmentResult:
        """Alias for assess() — preferred public interface."""
        return self.assess(target)

    def assess(self, target: AssessmentTarget) -> AssessmentResult:
        """Run the full two-phase assessment pipeline."""
        start = time.monotonic()
        all_findings: list[ControlFinding] = []
        controls_run: list[str] = []
        controls_passed: list[str] = []
        controls_failed: list[str] = []

        # Phase 1: Auditable controls
        logger.debug("Phase 1: running %d auditable controls.", len(self._auditable))
        phase1_findings = self._run_controls(self._auditable, target)
        all_findings.extend(phase1_findings)

        # Enrich target with Phase 1 context for Phase 2
        enriched = self._enrich_target(target, phase1_findings)

        # Phase 2: Real-Time + Hybrid controls
        logger.debug("Phase 2: running %d RT + %d hybrid controls.", len(self._realtime), len(self._hybrid))
        phase2_findings = self._run_controls(self._realtime + self._hybrid, enriched)
        all_findings.extend(phase2_findings)

        # Aggregate pass/fail
        for control in self._auditable + self._realtime + self._hybrid:
            cid = control.control_id
            controls_run.append(cid)
            has_failure = any(
                f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
                for f in all_findings
                if f.control_id == cid
            )
            (controls_failed if has_failure else controls_passed).append(cid)

        result = AssessmentResult(
            target=target,
            findings=all_findings,
            controls_run=controls_run,
            controls_passed=controls_passed,
            controls_failed=controls_failed,
            policy_fingerprint=self.policy.fingerprint,
            duration_ms=round((time.monotonic() - start) * 1000, 2),
        )
        result.overall_risk_score = result.compute_risk_score()

        logger.info(
            "Assessment complete: %d findings, risk %.1f, %.0fms.",
            result.finding_count,
            result.overall_risk_score,
            result.duration_ms,
        )
        return result

    def _run_controls(self, controls: list, target: AssessmentTarget) -> list[ControlFinding]:
        findings: list[ControlFinding] = []
        for control in controls:
            try:
                findings.extend(control.safe_assess(target))
            except Exception as exc:
                logger.error("Control %s unhandled exception: %s", control.control_id, exc)
        return findings

    def _enrich_target(self, target: AssessmentTarget, phase1_findings: list[ControlFinding]) -> AssessmentTarget:
        enriched = target.model_copy(deep=True)
        high_sev = [f for f in phase1_findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        enriched.metadata["phase1_findings_count"] = len(phase1_findings)
        enriched.metadata["phase1_high_severity"] = [f.control_id for f in high_sev]
        enriched.metadata["phase1_risk_scores"] = {f.control_id: f.risk_score for f in phase1_findings}
        return enriched
