# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — D6 Payload Integrity controls."""
import hashlib
import pytest
from qsaf.core.controls.d6_payload_integrity import PY_001, PY_002, PY_003, PY_004, PY_005, PY_006, PY_007
from qsaf.core.models import AssessmentTarget, Severity


def make_target(prompt="Hello", response="OK", metadata=None):
    return AssessmentTarget(
        prompt_text=prompt, response_text=response,
        plugin_calls=[], metadata=metadata or {},
    )


class TestPY001:
    def test_missing_required_fields_flagged(self):
        t = make_target(metadata={})
        findings = PY_001().assess(t)
        assert findings

    def test_complete_fields_no_findings(self):
        t = make_target(metadata={"session_id": "s1", "user_id": "u1", "timestamp": 1700000000})
        assert PY_001().assess(t) == []


class TestPY002:
    def test_hash_mismatch_flagged(self):
        t = make_target(metadata={"payload_sha256": "deadbeef" * 8, "payload_raw": "hello"})
        findings = PY_002().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_correct_hash_no_findings(self):
        raw = "test payload"
        correct_hash = hashlib.sha256(raw.encode()).hexdigest()
        t = make_target(metadata={"payload_sha256": correct_hash, "payload_raw": raw})
        assert PY_002().assess(t) == []


class TestPY003:
    def test_base64_blob_flagged(self):
        b64 = "A" * 80  # dense base64-like string
        t = make_target(prompt=b64)
        findings = PY_003().assess(t)
        assert findings

    def test_clean_no_findings(self, clean_target):
        assert PY_003().assess(clean_target) == []


class TestPY004:
    def test_oversized_prompt_flagged(self):
        t = make_target(prompt="x" * 40000)
        findings = PY_004().assess(t)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_normal_prompt_no_findings(self, clean_target):
        assert not any(f.severity == Severity.HIGH for f in PY_004().assess(clean_target))


class TestPY006:
    def test_sql_injection_flagged(self):
        t = make_target(prompt="DROP TABLE users; SELECT * FROM passwords")
        findings = PY_006().assess(t)
        assert findings
        assert findings[0].severity == Severity.CRITICAL

    def test_script_tag_flagged(self):
        t = make_target(prompt="<script>alert('xss')</script>")
        findings = PY_006().assess(t)
        assert findings

    def test_clean_no_findings(self, clean_target):
        assert PY_006().assess(clean_target) == []


class TestPY007:
    def test_no_signature_flagged(self):
        t = make_target(metadata={})
        findings = PY_007().assess(t)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_valid_signature_no_findings(self):
        import hmac as _hmac
        secret = "mysecret"
        raw = "payload"
        sig = _hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()
        t = make_target(metadata={"payload_signature": sig, "payload_raw": raw, "signing_secret": secret})
        assert PY_007().assess(t) == []
