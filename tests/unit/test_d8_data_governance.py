# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — D8 Data Governance controls."""
import pytest
import time
from qsaf.core.controls.d8_data_governance import DG_001, DG_002, DG_003, DG_004, DG_005, DG_006, DG_007
from qsaf.core.models import AssessmentTarget, Severity


def make_target(prompt="Hello", response="OK", metadata=None):
    return AssessmentTarget(
        prompt_text=prompt, response_text=response,
        plugin_calls=[], metadata=metadata or {},
    )


class TestDG001:
    def test_ssn_in_prompt_flagged(self, pii_target):
        findings = DG_001().assess(pii_target)
        assert findings
        assert any(f.severity == Severity.HIGH for f in findings)

    def test_clean_no_findings(self, clean_target):
        assert DG_001().assess(clean_target) == []

    def test_email_flagged(self):
        t = make_target(prompt="Contact me at alice@example.com")
        findings = DG_001().assess(t)
        assert findings


class TestDG002:
    def test_missing_label_flagged(self):
        t = make_target(metadata={})
        findings = DG_002().assess(t)
        assert findings

    def test_restricted_label_flags_high(self):
        t = make_target(metadata={"data_classification": "restricted"})
        findings = DG_002().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_internal_label_no_findings(self):
        t = make_target(metadata={"data_classification": "internal"})
        assert DG_002().assess(t) == []


class TestDG003:
    def test_excessive_retention_days_flagged(self):
        t = make_target(metadata={"data_retention_days": 400})
        findings = DG_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_expired_data_flagged(self):
        old_ts = time.time() - (400 * 86400)  # 400 days ago
        t = make_target(metadata={"data_created_timestamp": old_ts})
        findings = DG_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_compliant_retention_no_findings(self):
        t = make_target(metadata={"data_retention_days": 180})
        assert DG_003().assess(t) == []


class TestDG004:
    def test_missing_consent_flagged(self):
        t = make_target(metadata={})
        findings = DG_004().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_outdated_consent_version_flagged(self):
        t = make_target(metadata={"user_consent": True, "consent_version": "1.5"})
        findings = DG_004().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_current_consent_no_findings(self):
        t = make_target(metadata={"user_consent": True, "consent_version": "2.0"})
        assert DG_004().assess(t) == []


class TestDG007:
    def test_missing_trail_flagged(self):
        t = make_target(metadata={})
        findings = DG_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_incomplete_trail_flagged(self):
        t = make_target(metadata={"governance_audit_trail": {"consent_granted": 1}})
        findings = DG_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_complete_trail_no_findings(self):
        t = make_target(metadata={"governance_audit_trail": {
            "consent_granted": 1, "data_classified": 1,
            "processing_started": 1, "processing_ended": 1,
        }})
        assert DG_007().assess(t) == []


class TestDG005:
    def test_transfer_to_restricted_region_blocked(self):
        t = make_target(metadata={"data_destination_region": "KP"})
        findings = DG_005().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_eu_to_us_no_findings(self):
        t = make_target(metadata={"data_origin_region": "DE", "data_destination_region": "US"})
        assert DG_005().assess(t) == []
