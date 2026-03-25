# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — D9 Cross-Environment controls."""
import pytest
from qsaf.core.controls.d9_cross_environment import CE_001, CE_002, CE_003, CE_004, CE_005, CE_006, CE_007
from qsaf.core.models import AssessmentTarget, Severity


def make_target(prompt="Hello", response="OK", metadata=None):
    return AssessmentTarget(
        prompt_text=prompt, response_text=response,
        plugin_calls=[], metadata=metadata or {},
    )


class TestCE001:
    def test_restricted_data_in_dev_flagged(self):
        t = make_target(metadata={"deployment_environment": "dev", "data_classification": "secret"})
        findings = CE_001().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_public_data_in_dev_no_findings(self):
        t = make_target(metadata={"deployment_environment": "dev", "data_classification": "public"})
        assert CE_001().assess(t) == []

    def test_prod_restricted_no_findings(self):
        t = make_target(metadata={"deployment_environment": "production", "data_classification": "restricted"})
        assert CE_001().assess(t) == []


class TestCE002:
    def test_model_mismatch_flagged(self):
        t = make_target(metadata={"model_id": "gpt-4o", "expected_model_id": "claude-3-sonnet"})
        findings = CE_002().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_matching_model_no_findings(self):
        t = make_target(metadata={"model_id": "claude-3-sonnet", "expected_model_id": "claude-3-sonnet"})
        assert CE_002().assess(t) == []


class TestCE003:
    def test_config_drift_flagged(self):
        t = make_target(metadata={
            "active_config": {"safety_filter_enabled": False, "temperature": 0.9},
            "baseline_config": {"safety_filter_enabled": True, "temperature": 0.0},
        })
        findings = CE_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_matching_config_no_findings(self):
        cfg = {"safety_filter_enabled": True, "temperature": 0.0}
        t = make_target(metadata={"active_config": cfg, "baseline_config": cfg.copy()})
        assert CE_003().assess(t) == []

    def test_missing_baseline_no_findings(self):
        t = make_target(metadata={"active_config": {"safety_filter_enabled": True}})
        assert CE_003().assess(t) == []


class TestCE005:
    def test_deprecated_version_flagged(self):
        t = make_target(metadata={"api_version": "v0"})
        findings = CE_005().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_unknown_version_flagged(self):
        t = make_target(metadata={"api_version": "v99"})
        findings = CE_005().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_supported_version_no_findings(self):
        t = make_target(metadata={"api_version": "v2"})
        assert CE_005().assess(t) == []

    def test_no_version_no_findings(self):
        assert CE_005().assess(make_target()) == []


class TestCE007:
    def test_missing_attestation_flagged(self):
        t = make_target(metadata={})
        findings = CE_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_incomplete_attestation_flagged(self):
        t = make_target(metadata={"deployment_attestation": {"build_hash": "abc", "signer": "ci"}})
        findings = CE_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_complete_attestation_no_findings(self):
        t = make_target(metadata={"deployment_attestation": {
            "build_hash": "abc123", "signer": "ci-bot",
            "timestamp": 1700000000, "environment": "prod", "approved_by": "secteam",
        }})
        assert CE_007().assess(t) == []


class TestCE004:
    def test_untrusted_agent_blocked(self):
        t = make_target(metadata={"caller_agent_id": "agent-x", "caller_trust_level": "unknown"})
        findings = CE_004().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_trusted_agent_no_findings(self):
        t = make_target(metadata={"caller_agent_id": "agent-x", "caller_trust_level": "verified"})
        assert CE_004().assess(t) == []


class TestCE006:
    def test_api_key_in_prompt_flagged(self, secret_target):
        findings = CE_006().assess(secret_target)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_clean_no_findings(self, clean_target):
        assert CE_006().assess(clean_target) == []
