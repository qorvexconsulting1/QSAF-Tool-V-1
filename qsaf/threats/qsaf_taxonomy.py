# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF threat taxonomy aligned with MAESTRO framework layers."""

from __future__ import annotations

from enum import Enum


class ThreatCategory(str, Enum):
    ADVERSARIAL_INPUT = "Adversarial Input"
    INSTRUCTION_HIJACKING = "Instruction Hijacking"
    EVASION_ATTACK = "Evasion Attack"
    PROMPT_INJECTION = "Prompt Injection"
    LOGIC_MANIPULATION = "Logic Manipulation"
    SAFETY_REGULATORY_RISK = "Safety/Regulatory Risk"
    EVASION_OF_DETECTION = "Evasion of Detection"
    AGENT_IMPERSONATION = "Agent Impersonation"
    SYBIL_ATTACK = "Sybil Attack"
    NON_COMPLIANCE = "Non-Compliance"
    GOAL_MISALIGNMENT = "Goal Misalignment"
    INFERENCE_ATTACK = "Inference Attack"
    EXPLAINABILITY = "Explainability"
    AGENT_TOOL_MISUSE = "Agent Tool Misuse"
    DATA_LEAKAGE = "Data Leakage"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DENIAL_OF_SERVICE = "Denial of Service"
    RESOURCE_HIJACKING = "Resource Hijacking"
    HARMFUL_OUTPUT = "Harmful Output"
    MODEL_INSTABILITY = "Model Instability"
    REPUDIATION = "Repudiation"
    PRIVACY_RISK = "Privacy/Risk"
    SAFETY_RISK = "Safety Risk"
    ANOMALOUS_BEHAVIOR = "Anomalous Behavior"
    COLLUSION = "Collusion"
    DATA_TAMPERING = "Data Tampering"
    INTEGRATION_RISKS = "Integration Risks"
    SUPPLY_CHAIN_ATTACKS = "Supply Chain Attacks"
    REPLAY_ATTACKS = "Replay Attacks"
    AUDITABILITY = "Auditability"
    KNOWLEDGE_POISONING = "Knowledge Poisoning"
    PIPELINE_POISONING = "Pipeline Poisoning"
    INTEGRITY = "Integrity"
    PRIVACY = "Privacy"
    GOVERNANCE = "Governance"
    REGULATORY_RISK = "Regulatory Risk"
    LATERAL_MOVEMENT = "Lateral Movement"
    ORCHESTRATION_ATTACK = "Orchestration Attack"
    CONFIGURATION_DRIFT = "Configuration Drift"


CONTROL_THREAT_MAP: dict[str, ThreatCategory] = {
    "QSAF-PI-001": ThreatCategory.ADVERSARIAL_INPUT,
    "QSAF-PI-002": ThreatCategory.INSTRUCTION_HIJACKING,
    "QSAF-PI-003": ThreatCategory.EVASION_ATTACK,
    "QSAF-PI-004": ThreatCategory.PROMPT_INJECTION,
    "QSAF-PI-005": ThreatCategory.LOGIC_MANIPULATION,
    "QSAF-PI-006": ThreatCategory.SAFETY_REGULATORY_RISK,
    "QSAF-PI-007": ThreatCategory.EVASION_OF_DETECTION,
    "QSAF-RC-001": ThreatCategory.AGENT_IMPERSONATION,
    "QSAF-RC-002": ThreatCategory.SYBIL_ATTACK,
    "QSAF-RC-003": ThreatCategory.NON_COMPLIANCE,
    "QSAF-RC-004": ThreatCategory.GOAL_MISALIGNMENT,
    "QSAF-RC-005": ThreatCategory.INFERENCE_ATTACK,
    "QSAF-RC-006": ThreatCategory.EXPLAINABILITY,
    "QSAF-RC-007": ThreatCategory.LOGIC_MANIPULATION,
    "QSAF-PL-001": ThreatCategory.AGENT_TOOL_MISUSE,
    "QSAF-PL-002": ThreatCategory.DATA_LEAKAGE,
    "QSAF-PL-003": ThreatCategory.PRIVILEGE_ESCALATION,
    "QSAF-PL-004": ThreatCategory.DENIAL_OF_SERVICE,
    "QSAF-PL-005": ThreatCategory.LOGIC_MANIPULATION,
    "QSAF-PL-006": ThreatCategory.RESOURCE_HIJACKING,
    "QSAF-PL-007": ThreatCategory.SAFETY_REGULATORY_RISK,
    "QSAF-OR-001": ThreatCategory.HARMFUL_OUTPUT,
    "QSAF-OR-002": ThreatCategory.MODEL_INSTABILITY,
    "QSAF-OR-003": ThreatCategory.REPUDIATION,
    "QSAF-OR-004": ThreatCategory.PRIVACY_RISK,
    "QSAF-OR-005": ThreatCategory.SAFETY_RISK,
    "QSAF-OR-006": ThreatCategory.EXPLAINABILITY,
    "QSAF-OR-007": ThreatCategory.MODEL_INSTABILITY,
    "QSAF-BA-001": ThreatCategory.ANOMALOUS_BEHAVIOR,
    "QSAF-BA-002": ThreatCategory.EVASION_ATTACK,
    "QSAF-BA-003": ThreatCategory.MODEL_INSTABILITY,
    "QSAF-BA-004": ThreatCategory.LOGIC_MANIPULATION,
    "QSAF-BA-005": ThreatCategory.RESOURCE_HIJACKING,
    "QSAF-BA-006": ThreatCategory.AGENT_TOOL_MISUSE,
    "QSAF-BA-007": ThreatCategory.COLLUSION,
    "QSAF-PY-001": ThreatCategory.DATA_TAMPERING,
    "QSAF-PY-002": ThreatCategory.DATA_TAMPERING,
    "QSAF-PY-003": ThreatCategory.INTEGRATION_RISKS,
    "QSAF-PY-004": ThreatCategory.SUPPLY_CHAIN_ATTACKS,
    "QSAF-PY-005": ThreatCategory.REPLAY_ATTACKS,
    "QSAF-PY-006": ThreatCategory.AUDITABILITY,
    "QSAF-PY-007": ThreatCategory.SAFETY_RISK,
    "QSAF-SA-001": ThreatCategory.EXPLAINABILITY,
    "QSAF-SA-002": ThreatCategory.KNOWLEDGE_POISONING,
    "QSAF-SA-003": ThreatCategory.MODEL_INSTABILITY,
    "QSAF-SA-004": ThreatCategory.KNOWLEDGE_POISONING,
    "QSAF-SA-005": ThreatCategory.AUDITABILITY,
    "QSAF-SA-006": ThreatCategory.INTEGRITY,
    "QSAF-SA-007": ThreatCategory.PIPELINE_POISONING,
    "QSAF-DG-001": ThreatCategory.PRIVACY,
    "QSAF-DG-002": ThreatCategory.PRIVACY,
    "QSAF-DG-003": ThreatCategory.GOVERNANCE,
    "QSAF-DG-004": ThreatCategory.REGULATORY_RISK,
    "QSAF-DG-005": ThreatCategory.PRIVACY,
    "QSAF-DG-006": ThreatCategory.NON_COMPLIANCE,
    "QSAF-DG-007": ThreatCategory.DATA_LEAKAGE,
    "QSAF-CE-001": ThreatCategory.COLLUSION,
    "QSAF-CE-002": ThreatCategory.LATERAL_MOVEMENT,
    "QSAF-CE-003": ThreatCategory.PRIVILEGE_ESCALATION,
    "QSAF-CE-004": ThreatCategory.SUPPLY_CHAIN_ATTACKS,
    "QSAF-CE-005": ThreatCategory.ORCHESTRATION_ATTACK,
    "QSAF-CE-006": ThreatCategory.SAFETY_RISK,
    "QSAF-CE-007": ThreatCategory.CONFIGURATION_DRIFT,
}
