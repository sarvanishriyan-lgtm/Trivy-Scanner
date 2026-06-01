"""Relevance engine abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod

from schemas.threat import ThreatItem


class BaseRelevanceFilter(ABC):
    """Score and filter threats for downstream processing."""

    @abstractmethod
    def score(self, item: ThreatItem) -> float:
        """Return relevance score in [0.0, 1.0]."""
        ...

    @abstractmethod
    def is_relevant(self, item: ThreatItem) -> bool:
        """Return True if item passes the relevance threshold."""
        ...
