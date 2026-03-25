# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Pydantic data models for QSAF assessment results."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, model_validator


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class EnforcementType(str, Enum):
    REAL_TIME = "Real-Time"
    AUDITABLE = "Auditable"
    HYBRID = "Hybrid"


class MAESTROLayer(str, Enum):
    L1_FOUNDATION_MODELS = "L1: Foundation Models"
    L2_DATA_OPS = "L2: Data Operations"
    L3_AGENT_FRAMEWORKS = "L3: Agent Frameworks"
    L4_INFRASTRUCTURE = "L4: Infrastructure"
    L5_OBS_EVALUATION = "L5: Obs & Evaluation"
    L6_SEC_COMPLIANCE = "L6: Sec & Compliance"
    L7_AGENT_ECOSYSTEM = "L7: Agent Ecosystem"


class ControlDomain(str, Enum):
    D1_PROMPT_INJECTION = "D1: Prompt Injection Protection"
    D2_ROLE_CONTEXT = "D2: Role & Context Manipulation"
    D3_PLUGIN_ABUSE = "D3: Plugin Abuse Monitoring"
    D4_OUTPUT_RISK = "D4: Output Risk & Response Control"
    D5_BEHAVIORAL_ANOMALY = "D5: Behavioral Anomaly Detection"
    D6_PAYLOAD_INTEGRITY = "D6: Payload Integrity & Signing"
    D7_RAG_MONITORING = "D7: Source Attribution & RAG Monitoring"
    D8_DATA_GOVERNANCE = "D8: Data Governance & Retention"
    D9_CROSS_ENVIRONMENT = "D9: Cross-Environment Defense"


class ControlMetadata(BaseModel):
    control_id: str = Field(..., description="e.g. QSAF-PI-001")
    title: str
    domain: ControlDomain
    enforcement: EnforcementType
    maestro_layer: MAESTROLayer
    threat_focus: str
    version: str = "1.0.0"


class AssessmentTarget(BaseModel):
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: str = "default"
    prompt_text: str | None = None
    response_text: str | None = None
    plugin_calls: list[dict[str, Any]] = Field(default_factory=list)
    rag_documents: list[dict[str, Any]] = Field(default_factory=list)
    role_context: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ControlFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    control_id: str
    control_title: str
    domain: ControlDomain
    severity: Severity
    enforcement: EnforcementType
    maestro_layer: MAESTROLayer
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    fingerprint: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def compute_fingerprint(self) -> "ControlFinding":
        if not self.fingerprint:
            content = f"{self.control_id}:{self.title}:{self.description}"
            self.fingerprint = hashlib.sha256(content.encode()).hexdigest()[:16]
        return self


class AssessmentResult(BaseModel):
    assessment_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    target: AssessmentTarget
    findings: list[ControlFinding] = Field(default_factory=list)
    controls_run: list[str] = Field(default_factory=list)
    controls_passed: list[str] = Field(default_factory=list)
    controls_failed: list[str] = Field(default_factory=list)
    overall_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    policy_fingerprint: str = ""
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def critical_findings(self) -> list[ControlFinding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def high_findings(self) -> list[ControlFinding]:
        return [f for f in self.findings if f.severity == Severity.HIGH]

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def compute_risk_score(self) -> float:
        if not self.findings:
            return 0.0
        weights = {
            Severity.CRITICAL: 1.0,
            Severity.HIGH: 0.7,
            Severity.MEDIUM: 0.4,
            Severity.LOW: 0.2,
            Severity.INFO: 0.05,
        }
        total = sum(weights.get(f.severity, 0) * f.risk_score for f in self.findings)
        count = len(self.findings)
        return min(round(total / count, 2), 100.0) if count > 0 else 0.0


class Report(BaseModel):
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    results: list[AssessmentResult]
    total_findings: int = 0
    total_critical: int = 0
    total_high: int = 0
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def compute_totals(self) -> "Report":
        self.total_findings = sum(r.finding_count for r in self.results)
        self.total_critical = sum(len(r.critical_findings) for r in self.results)
        self.total_high = sum(len(r.high_findings) for r in self.results)
        return self
