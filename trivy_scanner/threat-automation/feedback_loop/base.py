"""Feedback loop abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from schemas.detection import DetectionRule


class BaseFeedbackHandler(ABC):
    """Capture and apply analyst feedback on generated rules."""

    @abstractmethod
    def record(self, rule: DetectionRule, feedback: dict[str, Any]) -> None:
        """Persist feedback for a rule."""
        ...

    @abstractmethod
    def get_feedback(self, rule_id: str) -> dict[str, Any] | None:
        """Retrieve feedback for a rule."""
        ...
