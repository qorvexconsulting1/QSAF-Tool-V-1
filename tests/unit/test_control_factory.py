# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Unit tests — control_factory.py"""
import pytest
from qsaf.core.control_factory import (
    build_controls,
    build_auditable_controls,
    build_realtime_controls,
    build_hybrid_controls,
    get_control_catalog,
    get_control_by_id,
    controls_by_domain,
)
from qsaf.core.models import ControlDomain, EnforcementType
from qsaf.config.constants import TOTAL_CONTROLS, TOTAL_DOMAINS


def test_build_controls_returns_all_63():
    assert len(build_controls()) == TOTAL_CONTROLS


def test_catalog_has_63_entries():
    catalog = get_control_catalog()
    assert len(catalog) == TOTAL_CONTROLS


def test_all_control_ids_unique():
    ids = [m.control_id for m in get_control_catalog()]
    assert len(ids) == len(set(ids))


def test_auditable_controls_count():
    auditable = build_auditable_controls()
    assert len(auditable) == 29


def test_realtime_controls_count():
    realtime = build_realtime_controls()
    assert len(realtime) == 32


def test_hybrid_controls_count():
    hybrid = build_hybrid_controls()
    assert len(hybrid) == 2


def test_enforcement_types_sum_to_63():
    a = build_auditable_controls()
    r = build_realtime_controls()
    h = build_hybrid_controls()
    assert len(a) + len(r) + len(h) == 63


def test_domain_filter():
    d1 = build_controls(domain=ControlDomain.D1_PROMPT_INJECTION)
    assert len(d1) == 7
    assert all(c.metadata.domain == ControlDomain.D1_PROMPT_INJECTION for c in d1)


def test_get_control_by_id_found():
    ctrl = get_control_by_id("QSAF-PI-001")
    assert ctrl is not None
    assert ctrl.metadata.control_id == "QSAF-PI-001"


def test_get_control_by_id_not_found():
    assert get_control_by_id("QSAF-XX-999") is None


def test_controls_by_domain_has_9_domains():
    by_domain = controls_by_domain()
    assert len(by_domain) == TOTAL_DOMAINS


def test_controls_by_domain_each_has_7():
    for domain, controls in controls_by_domain().items():
        assert len(controls) == 7, f"{domain} should have 7 controls, got {len(controls)}"
