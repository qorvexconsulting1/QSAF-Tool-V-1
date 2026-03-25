# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""ControlPolicy: YAML-based configuration with strict/balanced/permissive presets."""

from __future__ import annotations

import copy
import hashlib
import logging
from pathlib import Path
from typing import Any

import yaml

from qsaf.core.exceptions import PolicyLoadError, PolicyValidationError
from qsaf.core.models import EnforcementType, Severity

logger = logging.getLogger(__name__)

_DATA_DIR = Path(__file__).parent.parent / "data" / "policies"

_DEFAULT_POLICY: dict[str, Any] = {
    "version": "1.0",
    "preset": "balanced",
    "enabled_domains": ["PI", "RC", "PL", "OR", "BA", "PY", "SA", "DG", "CE"],
    "disabled_controls": [],
    "severity_overrides": {},
    "enforcement_filter": None,
    "risk_score_threshold": 50.0,
    "llm": {
        "enabled": False,
        "model": "gpt-4o",
        "max_tokens": 2048,
        "timeout_seconds": 30,
    },
    "real_time": {
        "block_on_critical": True,
        "block_on_high": False,
        "escalation_webhook": None,
    },
    "auditable": {
        "sign_findings": False,
        "retention_days": 90,
    },
    "hybrid": {
        "real_time_first": True,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class ControlPolicy:
    def __init__(self, config: dict[str, Any]) -> None:
        self._config = config
        import json as _json
        self._fingerprint = hashlib.sha256(
            _json.dumps(config, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]

    @classmethod
    def default(cls) -> "ControlPolicy":
        return cls(copy.deepcopy(_DEFAULT_POLICY))

    @classmethod
    def strict(cls) -> "ControlPolicy":
        return cls._load_preset(_DATA_DIR / "strict.yaml", "strict")

    @classmethod
    def balanced(cls) -> "ControlPolicy":
        return cls._load_preset(_DATA_DIR / "balanced.yaml", "balanced")

    @classmethod
    def permissive(cls) -> "ControlPolicy":
        return cls._load_preset(_DATA_DIR / "permissive.yaml", "permissive")

    @classmethod
    def from_file(cls, path: str | Path) -> "ControlPolicy":
        try:
            with open(path) as f:
                override = yaml.safe_load(f) or {}
        except Exception as exc:
            raise PolicyLoadError(f"Cannot load policy from {path}: {exc}") from exc
        return cls(_deep_merge(_DEFAULT_POLICY, override))

    @classmethod
    def _load_preset(cls, path: Path, name: str) -> "ControlPolicy":
        if not path.exists():
            logger.warning("Preset '%s' not found at %s, using defaults.", name, path)
            return cls.default()
        return cls.from_file(path)

    def is_control_enabled(self, control_id: str) -> bool:
        return control_id not in self._config.get("disabled_controls", [])

    def is_domain_enabled(self, domain_prefix: str) -> bool:
        return domain_prefix in self._config.get("enabled_domains", [])

    def severity_override(self, control_id: str) -> Severity | None:
        raw = self._config.get("severity_overrides", {}).get(control_id)
        return Severity(raw) if raw else None

    def enforcement_filter(self) -> EnforcementType | None:
        raw = self._config.get("enforcement_filter")
        return EnforcementType(raw) if raw else None

    @property
    def risk_score_threshold(self) -> float:
        return float(self._config.get("risk_score_threshold", 50.0))

    @property
    def block_on_critical(self) -> bool:
        return bool(self._config.get("real_time", {}).get("block_on_critical", True))

    @property
    def llm_enabled(self) -> bool:
        return bool(self._config.get("llm", {}).get("enabled", False))

    @property
    def fingerprint(self) -> str:
        return self._fingerprint

    def get(self, key: str, default: Any = None) -> Any:
        return self._config.get(key, default)

    def validate(self) -> None:
        if "version" not in self._config:
            raise PolicyValidationError("Policy missing 'version' field.")
