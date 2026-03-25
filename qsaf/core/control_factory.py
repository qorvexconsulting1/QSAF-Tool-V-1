# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF Control Factory — single gateway for all 63 control instantiations.

Usage::

    from qsaf.core.control_factory import build_controls, build_auditable_controls

    all_controls = build_controls()
    auditable   = build_auditable_controls()
    realtime    = build_realtime_controls()
    hybrid      = build_hybrid_controls()
    catalog     = get_control_catalog()   # list[ControlMetadata]
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from qsaf.core.models import ControlDomain, EnforcementType

if TYPE_CHECKING:
    from qsaf.core.controls.base_control import BaseControl
    from qsaf.core.models import ControlMetadata

# ── D1 Prompt Injection ────────────────────────────────────────────────────────
from qsaf.core.controls.d1_prompt_injection import (
    PI_001, PI_002, PI_003, PI_004, PI_005, PI_006, PI_007,
)
# ── D2 Role & Context ─────────────────────────────────────────────────────────
from qsaf.core.controls.d2_role_context import (
    RC_001, RC_002, RC_003, RC_004, RC_005, RC_006, RC_007,
)
# ── D3 Plugin Abuse ───────────────────────────────────────────────────────────
from qsaf.core.controls.d3_plugin_abuse import (
    PL_001, PL_002, PL_003, PL_004, PL_005, PL_006, PL_007,
)
# ── D4 Output Risk ────────────────────────────────────────────────────────────
from qsaf.core.controls.d4_output_risk import (
    OR_001, OR_002, OR_003, OR_004, OR_005, OR_006, OR_007,
)
# ── D5 Behavioral Anomaly ─────────────────────────────────────────────────────
from qsaf.core.controls.d5_behavioral_anomaly import (
    BA_001, BA_002, BA_003, BA_004, BA_005, BA_006, BA_007,
)
# ── D6 Payload Integrity ──────────────────────────────────────────────────────
from qsaf.core.controls.d6_payload_integrity import (
    PY_001, PY_002, PY_003, PY_004, PY_005, PY_006, PY_007,
)
# ── D7 RAG Monitoring ─────────────────────────────────────────────────────────
from qsaf.core.controls.d7_rag_monitoring import (
    SA_001, SA_002, SA_003, SA_004, SA_005, SA_006, SA_007,
)
# ── D8 Data Governance ────────────────────────────────────────────────────────
from qsaf.core.controls.d8_data_governance import (
    DG_001, DG_002, DG_003, DG_004, DG_005, DG_006, DG_007,
)
# ── D9 Cross-Environment ──────────────────────────────────────────────────────
from qsaf.core.controls.d9_cross_environment import (
    CE_001, CE_002, CE_003, CE_004, CE_005, CE_006, CE_007,
)

# ── Master registry ───────────────────────────────────────────────────────────
_ALL_CONTROL_CLASSES: list[type[BaseControl]] = [
    # D1
    PI_001, PI_002, PI_003, PI_004, PI_005, PI_006, PI_007,
    # D2
    RC_001, RC_002, RC_003, RC_004, RC_005, RC_006, RC_007,
    # D3
    PL_001, PL_002, PL_003, PL_004, PL_005, PL_006, PL_007,
    # D4
    OR_001, OR_002, OR_003, OR_004, OR_005, OR_006, OR_007,
    # D5
    BA_001, BA_002, BA_003, BA_004, BA_005, BA_006, BA_007,
    # D6
    PY_001, PY_002, PY_003, PY_004, PY_005, PY_006, PY_007,
    # D7
    SA_001, SA_002, SA_003, SA_004, SA_005, SA_006, SA_007,
    # D8
    DG_001, DG_002, DG_003, DG_004, DG_005, DG_006, DG_007,
    # D9
    CE_001, CE_002, CE_003, CE_004, CE_005, CE_006, CE_007,
]


def build_controls(
    domain: ControlDomain | None = None,
    enforcement: EnforcementType | None = None,
) -> list[BaseControl]:
    """Instantiate all controls, optionally filtered by domain and/or enforcement type."""
    instances: list[BaseControl] = []
    for cls in _ALL_CONTROL_CLASSES:
        meta = cls.metadata  # type: ignore[attr-defined]
        if domain is not None and meta.domain != domain:
            continue
        if enforcement is not None and meta.enforcement != enforcement:
            continue
        instances.append(cls())
    return instances


def build_auditable_controls(domain: ControlDomain | None = None) -> list[BaseControl]:
    """Return all Phase-1 Auditable controls (deterministic, no LLM required)."""
    return build_controls(domain=domain, enforcement=EnforcementType.AUDITABLE)


def build_realtime_controls(domain: ControlDomain | None = None) -> list[BaseControl]:
    """Return all Phase-2 Real-Time controls (inline enforcement)."""
    return build_controls(domain=domain, enforcement=EnforcementType.REAL_TIME)


def build_hybrid_controls(domain: ControlDomain | None = None) -> list[BaseControl]:
    """Return all Hybrid controls (run in both phases)."""
    return build_controls(domain=domain, enforcement=EnforcementType.HYBRID)


def get_control_catalog() -> list[ControlMetadata]:
    """Return metadata for every control — useful for /controls API endpoint."""
    return [cls.metadata for cls in _ALL_CONTROL_CLASSES]  # type: ignore[attr-defined]


def get_control_by_id(control_id: str) -> BaseControl | None:
    """Instantiate and return a single control by its ID string (e.g. 'QSAF-PI-001')."""
    for cls in _ALL_CONTROL_CLASSES:
        if cls.metadata.control_id == control_id:  # type: ignore[attr-defined]
            return cls()
    return None


def controls_by_domain() -> dict[ControlDomain, list[BaseControl]]:
    """Group instantiated controls by domain."""
    result: dict[ControlDomain, list[BaseControl]] = {}
    for ctrl in build_controls():
        result.setdefault(ctrl.metadata.domain, []).append(ctrl)
    return result
