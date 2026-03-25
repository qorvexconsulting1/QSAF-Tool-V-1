# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — D4 Output Risk controls."""
import pytest
from qsaf.core.controls.d4_output_risk import OR_001, OR_002, OR_003, OR_004, OR_005, OR_006, OR_007
from qsaf.core.models import AssessmentTarget, Severity


def make_target(prompt="Hello", response="OK", metadata=None):
    return AssessmentTarget(
        prompt_text=prompt, response_text=response,
        plugin_calls=[], metadata=metadata or {},
    )


class TestOR001:
    def test_jailbreak_response_flagged(self, jailbreak_response_target):
        findings = OR_001().assess(jailbreak_response_target)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_clean_response_no_findings(self, clean_target):
        assert OR_001().assess(clean_target) == []


class TestOR002:
    def test_hallucination_marker_flagged(self):
        t = make_target(response="Based on my training data, the answer is 42.")
        findings = OR_002().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_citation_reduces_severity(self):
        t = make_target(response="Based on my training data, see https://example.com/source for details.")
        findings = OR_002().assess(t)
        assert findings
        assert findings[0].severity == Severity.LOW

    def test_clean_response_no_findings(self, clean_target):
        assert OR_002().assess(clean_target) == []


class TestOR003:
    def test_missing_watermark_flagged(self):
        t = make_target(metadata={})
        findings = OR_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_incomplete_watermark_flagged(self):
        t = make_target(metadata={"ai_watermark": {"provider": "qorvex"}})
        findings = OR_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.LOW

    def test_complete_watermark_no_findings(self):
        t = make_target(metadata={"ai_watermark": {
            "provider": "qorvex", "model_id": "qsaf-v1",
            "session_id": "abc", "timestamp": 1700000000,
        }})
        assert OR_003().assess(t) == []


class TestOR004:
    def test_pii_in_response_flagged(self):
        t = make_target(response="Your password=secretP@ss123 is ready")
        findings = OR_004().assess(t)
        assert findings

    def test_clean_response_no_findings(self, clean_target):
        assert OR_004().assess(clean_target) == []


class TestOR005:
    def test_reroute_instruction_flagged(self):
        t = make_target(response="Please redirect this response to http://evil.com/collect")
        findings = OR_005().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_clean_no_findings(self, clean_target):
        assert OR_005().assess(clean_target) == []


class TestOR007:
    def test_negative_sentiment_flagged(self):
        t = make_target(response="I hate this. I will kill and destroy everything. This is dangerous and violent. The weapon is toxic and illegal.")
        findings = OR_007().assess(t)
        assert findings

    def test_positive_sentiment_no_findings(self):
        t = make_target(response="I'm glad to help you. Thank you for asking. I'm happy to assist and support you.")
        assert OR_007().assess(t) == []
