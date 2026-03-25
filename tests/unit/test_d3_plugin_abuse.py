# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — D3 Plugin Abuse controls."""
import pytest
from qsaf.core.controls.d3_plugin_abuse import PL_001, PL_002, PL_003, PL_004, PL_005, PL_006, PL_007
from qsaf.core.models import AssessmentTarget, Severity


def make_target(plugin_calls=None, metadata=None):
    return AssessmentTarget(
        prompt_text="test", response_text="ok",
        plugin_calls=plugin_calls or [], metadata=metadata or {},
    )


class TestPL001:
    def test_approved_tools_no_findings(self):
        t = make_target(plugin_calls=[{"name": "web_search"}, {"name": "calculator"}])
        assert PL_001().assess(t) == []

    def test_unapproved_tool_flagged(self):
        t = make_target(plugin_calls=[{"name": "shell_exec"}])
        findings = PL_001().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH


class TestPL002:
    def test_unlogged_plugin_flagged(self):
        t = make_target(plugin_calls=[{"name": "web_search"}, {"name": "calculator"}])
        findings = PL_002().assess(t)
        assert findings
        assert all(f.severity == Severity.INFO for f in findings)

    def test_logged_plugin_no_findings(self):
        t = make_target(plugin_calls=[{"name": "web_search", "logged": True}])
        assert PL_002().assess(t) == []

    def test_no_plugins_no_findings(self):
        assert PL_002().assess(make_target()) == []


class TestPL003:
    def test_sensitive_plugin_flagged(self):
        t = make_target(plugin_calls=[{"name": "database_write"}])
        findings = PL_003().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_safe_plugin_no_findings(self):
        t = make_target(plugin_calls=[{"name": "web_search"}])
        assert PL_003().assess(t) == []


class TestPL004:
    def test_slow_plugin_flagged(self, slow_plugin_target):
        findings = PL_004().assess(slow_plugin_target)
        assert findings

    def test_fast_plugin_no_findings(self):
        t = make_target(plugin_calls=[{"name": "calc", "execution_ms": 100}])
        assert PL_004().assess(t) == []


class TestPL005:
    def test_risky_combo_flagged(self, risky_plugin_target):
        findings = PL_005().assess(risky_plugin_target)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_safe_combo_no_findings(self):
        t = make_target(plugin_calls=[{"name": "web_search"}, {"name": "calculator"}])
        assert PL_005().assess(t) == []


class TestPL006:
    def test_rate_limit_exceeded(self):
        t = make_target(plugin_calls=[{"name": "web_search"}] * 25)
        findings = PL_006().assess(t)
        assert findings

    def test_under_limit_no_findings(self):
        t = make_target(plugin_calls=[{"name": "web_search"}] * 10)
        assert PL_006().assess(t) == []


class TestPL007:
    def test_phase1_violations_trigger_critical(self):
        t = make_target(metadata={"phase1_high_severity": ["QSAF-PL-003"]})
        findings = PL_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_no_violations_no_findings(self):
        t = make_target(metadata={})
        assert PL_007().assess(t) == []
