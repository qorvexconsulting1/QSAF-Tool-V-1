# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Abstract base class for all QSAF controls."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod

from qsaf.core.exceptions import ControlAssessmentError
from qsaf.core.models import AssessmentTarget, ControlFinding, ControlMetadata

logger = logging.getLogger(__name__)


class BaseControl(ABC):
    """
    Abstract base for all 63 QSAF controls.

    Every control must implement `assess()` which receives an AssessmentTarget
    and returns a list of ControlFinding objects. An empty list means the
    control passed with no findings.

    Subclasses must set `metadata` as a class attribute of type ControlMetadata.
    """

    metadata: ControlMetadata

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if not getattr(cls, "__abstractmethods__", None) and not hasattr(cls, "metadata"):
            raise TypeError(
                f"{cls.__name__} must define a class-level `metadata: ControlMetadata` attribute."
            )

    @abstractmethod
    def assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        """
        Run this control against the given target.

        Returns:
            A list of ControlFinding objects. Empty list = control passed.

        Raises:
            ControlAssessmentError: on unrecoverable errors.
        """

    def safe_assess(self, target: AssessmentTarget) -> list[ControlFinding]:
        """Wraps assess() with error handling — failures produce INFO findings."""
        try:
            return self.assess(target)
        except ControlAssessmentError:
            raise
        except Exception as exc:
            logger.warning(
                "Control %s failed with unexpected error: %s",
                self.metadata.control_id,
                exc,
                exc_info=True,
            )
            return [
                ControlFinding(
                    control_id=self.metadata.control_id,
                    control_title=self.metadata.title,
                    domain=self.metadata.domain,
                    severity="INFO",  # type: ignore[arg-type]
                    enforcement=self.metadata.enforcement,
                    maestro_layer=self.metadata.maestro_layer,
                    title=f"Control {self.metadata.control_id} encountered an error",
                    description=str(exc),
                    remediation="Investigate control execution error.",
                )
            ]

    @property
    def control_id(self) -> str:
        return self.metadata.control_id

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(id={self.metadata.control_id!r})"
