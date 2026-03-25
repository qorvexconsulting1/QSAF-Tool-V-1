# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
from __future__ import annotations
from abc import ABC, abstractmethod
from pathlib import Path
from qsaf.core.models import AssessmentResult, Report


class BaseReporter(ABC):
    @abstractmethod
    def render_result(self, result: AssessmentResult) -> str: ...

    @abstractmethod
    def render_report(self, report: Report) -> str: ...

    def write(self, content: str, path: str | Path) -> None:
        Path(path).write_text(content, encoding="utf-8")
