# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""FastAPI application entry point."""
from __future__ import annotations
import logging
import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware
from qsaf.api.router import router

logger = logging.getLogger(__name__)

app = FastAPI(
    title="QSAF Control Book API",
    description="Qorvex Security AI Framework — 63-control enforcement engine",
    version="0.1.0",
    contact={"name": "Hammad Atta", "email": "hatta@qorvexconsulting.com"},
    license_info={"name": "Apache 2.0"},
)
_CORS_ORIGINS = os.environ.get("QSAF_CORS_ORIGINS", "http://localhost,http://127.0.0.1").split(",")
app.add_middleware(CORSMiddleware, allow_origins=_CORS_ORIGINS, allow_methods=["POST", "GET"], allow_headers=["*"])


class _NoAuthWarningMiddleware(BaseHTTPMiddleware):
    """Inject X-QSAF-No-Auth-Warning header on unauthenticated responses."""
    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        response = await call_next(request)
        if getattr(request.state, "no_auth_warning", False):
            response.headers["X-QSAF-No-Auth-Warning"] = (
                "QSAF_API_KEY is not set. This endpoint is unauthenticated. "
                "Set QSAF_API_KEY before network deployment."
            )
        return response


app.add_middleware(_NoAuthWarningMiddleware)
app.include_router(router, prefix="/api/v1")

if not os.environ.get("QSAF_API_KEY"):
    logger.warning(
        "QSAF_API_KEY is not set — the API is running without authentication. "
        "Set QSAF_API_KEY before exposing this service on any network interface."
    )


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "qsaf-control-book"}
