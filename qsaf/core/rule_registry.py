# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Rule registry for loading versioned control packs from data/packs/."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from qsaf.core.exceptions import RulePackError

logger = logging.getLogger(__name__)
_PACKS_DIR = Path(__file__).parent.parent / "data" / "packs"


class RulePack:
    def __init__(self, pack_dir: Path) -> None:
        manifest = pack_dir / "pack.yaml"
        if not manifest.exists():
            raise RulePackError(f"Missing pack.yaml in {pack_dir}")
        with open(manifest) as f:
            data: dict[str, Any] = yaml.safe_load(f) or {}
        self.name: str = data.get("name", pack_dir.name)
        self.version: str = data.get("version", "0.0.0")
        self.domain: str = data.get("domain", "unknown")
        self.rules: list[dict[str, Any]] = data.get("rules", [])
        self.pack_dir = pack_dir

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        return next((r for r in self.rules if r.get("id") == rule_id), None)


class RuleRegistry:
    """Discovers and validates all rule packs under data/packs/."""

    def __init__(self) -> None:
        self._packs: dict[str, RulePack] = {}
        self._rule_index: dict[str, str] = {}
        self._load_packs()

    def _load_packs(self) -> None:
        if not _PACKS_DIR.exists():
            logger.warning("Packs directory not found: %s", _PACKS_DIR)
            return
        for pack_yaml in sorted(_PACKS_DIR.rglob("pack.yaml")):
            try:
                pack = RulePack(pack_yaml.parent)
                self._register_pack(pack)
            except RulePackError as exc:
                logger.warning("Skipping malformed pack at %s: %s", pack_yaml.parent, exc)

    def _register_pack(self, pack: RulePack) -> None:
        for rule in pack.rules:
            rid = rule.get("id", "")
            if rid in self._rule_index:
                raise RulePackError(f"Duplicate rule ID '{rid}' in pack '{pack.name}'.")
            self._rule_index[rid] = pack.name
        self._packs[pack.name] = pack
        logger.debug("Registered pack '%s' v%s (%d rules).", pack.name, pack.version, len(pack.rules))

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        pack_name = self._rule_index.get(rule_id)
        return self._packs[pack_name].get_rule(rule_id) if pack_name else None

    @property
    def pack_count(self) -> int:
        return len(self._packs)

    @property
    def rule_count(self) -> int:
        return len(self._rule_index)

    def catalog(self) -> list[dict[str, Any]]:
        return [
            {"pack": p.name, "version": p.version, "domain": p.domain, "rules": len(p.rules)}
            for p in self._packs.values()
        ]
