"""Detection engineering abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod

from schemas.detection import DetectionRule
from schemas.threat import ThreatItem


class BaseDetectionGenerator(ABC):
    """Generate detection rules from threat context."""

    @abstractmethod
    def generate(self, threat: ThreatItem) -> DetectionRule:
        """Produce a detection rule for the given threat."""
        ...
