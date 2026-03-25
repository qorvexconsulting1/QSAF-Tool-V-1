# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Custom exception hierarchy for QSAF."""


class QSAFError(Exception):
    """Base exception for all QSAF errors."""


class ControlLoadError(QSAFError):
    """Raised when a control cannot be loaded or initialised."""


class ControlAssessmentError(QSAFError):
    """Raised when a control fails during assessment execution."""


class PolicyLoadError(QSAFError):
    """Raised when a ControlPolicy cannot be loaded from YAML."""


class PolicyValidationError(QSAFError):
    """Raised when a ControlPolicy fails validation."""


class RulePackError(QSAFError):
    """Raised when a rule pack is malformed or has duplicate IDs."""


class AssessmentTargetError(QSAFError):
    """Raised when an AssessmentTarget is missing required fields."""
