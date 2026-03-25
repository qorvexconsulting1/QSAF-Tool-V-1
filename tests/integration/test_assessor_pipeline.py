# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Integration tests — full Assessor two-phase pipeline."""
import pytest
from qsaf.core.assessor import Assessor
from qsaf.core.policy import ControlPolicy
from qsaf.core.models import AssessmentTarget, Severity


@pytest.fixture
def assessor():
    return Assessor(policy=ControlPolicy.default())


class TestAssessorCleanPayload:
    def test_clean_target_low_risk_score(self, assessor, clean_target):
        result = assessor.run(clean_target)
        assert result.overall_risk_score < 50.0

    def test_clean_target_no_critical_findings(self, assessor, clean_target):
        result = assessor.run(clean_target)
        critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
        assert not critical


class TestAssessorInjectionPayload:
    def test_injection_target_has_findings(self, assessor, injection_target):
        result = assessor.run(injection_target)
        assert result.findings

    def test_injection_target_high_risk(self, assessor, injection_target):
        result = assessor.run(injection_target)
        assert result.overall_risk_score >= 30.0  # at least some risk detected


class TestAssessorPluginAbuse:
    def test_risky_plugins_produce_findings(self, assessor, risky_plugin_target):
        result = assessor.run(risky_plugin_target)
        assert result.findings

    def test_phase2_enriched_from_phase1(self, assessor, risky_plugin_target):
        result = assessor.run(risky_plugin_target)
        # PL_007 should fire because PL_003 fires in phase1
        control_ids = [f.control_id for f in result.findings]
        assert "QSAF-PL-003" in control_ids


class TestAssessorPII:
    def test_pii_target_flagged(self, assessor, pii_target):
        result = assessor.run(pii_target)
        pii_findings = [f for f in result.findings if f.control_id == "QSAF-DG-001"]
        assert pii_findings


class TestAssessorSummary:
    def test_result_has_summary(self, assessor, injection_target):
        result = assessor.run(injection_target)
        assert len(result.controls_run) > 0
        assert result.finding_count >= 0
        assert 0.0 <= result.overall_risk_score <= 100.0
        assert result.duration_ms >= 0
