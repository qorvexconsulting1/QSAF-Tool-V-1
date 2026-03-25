# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF API routes."""
from __future__ import annotations
import logging
import os
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Security, status
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel

from qsaf.core.assessor import Assessor
from qsaf.core.control_factory import get_control_by_id, get_control_catalog
from qsaf.core.models import AssessmentTarget
from qsaf.core.policy import ControlPolicy
from qsaf.core.reporters.json_reporter import JSONReporter
from qsaf.core.reporters.markdown_reporter import MarkdownReporter
from qsaf.core.reporters.sarif_reporter import SARIFReporter

logger = logging.getLogger(__name__)
router = APIRouter()

# ── API Key auth ───────────────────────────────────────────────────────────────
_API_KEY_NAME = "X-QSAF-API-Key"
_api_key_header = APIKeyHeader(name=_API_KEY_NAME, auto_error=False)
_QSAF_API_KEY = os.environ.get("QSAF_API_KEY", "")


def _require_api_key(
    request: Request,
    api_key: str | None = Security(_api_key_header),
) -> str:
    """Dependency: enforce API key when QSAF_API_KEY env var is set.

    When QSAF_API_KEY is unset the request is allowed through (dev mode),
    but an X-QSAF-No-Auth-Warning response header is added so API clients
    also see the signal — not just server logs.
    """
    if not _QSAF_API_KEY:
        request.state.no_auth_warning = True
        return "no-auth"
    if api_key != _QSAF_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-QSAF-API-Key header.",
        )
    return api_key


# ── Request / response models ─────────────────────────────────────────────────

class AssessRequest(BaseModel):
    target: AssessmentTarget
    policy_preset: Literal["strict", "balanced", "permissive", "default"] = "default"
    output_format: Literal["json", "markdown", "sarif"] = "json"


# ── Routes ────────────────────────────────────────────────────────────────────

@router.post("/assess")
async def assess(
    request: AssessRequest,
    _key: str = Depends(_require_api_key),
) -> dict:
    policy_map = {
        "strict": ControlPolicy.strict,
        "balanced": ControlPolicy.balanced,
        "permissive": ControlPolicy.permissive,
        "default": ControlPolicy.default,
    }
    assessor = Assessor(policy=policy_map[request.policy_preset]())
    result = assessor.run(request.target)
    reporters = {
        "json": JSONReporter(),
        "markdown": MarkdownReporter(),
        "sarif": SARIFReporter(),
    }
    return {
        "output": reporters[request.output_format].render_result(result),
        "assessment_id": result.assessment_id,
        "risk_score": result.overall_risk_score,
        "findings": result.finding_count,
        "duration_ms": result.duration_ms,
    }


@router.get("/controls")
async def list_controls(_key: str = Depends(_require_api_key)) -> list[dict]:
    return [m.model_dump() for m in get_control_catalog()]


@router.get("/controls/{control_id}")
async def get_control(
    control_id: str,
    _key: str = Depends(_require_api_key),
) -> dict:
    ctrl = get_control_by_id(control_id)
    if ctrl is None:
        raise HTTPException(status_code=404, detail=f"Control {control_id!r} not found.")
    return ctrl.metadata.model_dump()
