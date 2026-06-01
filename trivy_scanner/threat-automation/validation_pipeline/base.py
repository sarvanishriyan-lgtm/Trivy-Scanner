"""Validation pipeline abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from schemas.detection import DetectionRule


@dataclass
class ValidationResult:
    """Outcome of a validation step."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class BaseValidator(ABC):
    """Validate detection rules and artifacts."""

    @abstractmethod
    def validate(self, rule: DetectionRule) -> ValidationResult:
        """Run validation against the rule."""
        ...
