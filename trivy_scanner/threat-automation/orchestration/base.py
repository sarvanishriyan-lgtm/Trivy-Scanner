"""Orchestration abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BasePipeline(ABC):
    """Coordinate ingestion → relevance → detection → validation."""

    @abstractmethod
    def run(self) -> dict[str, Any]:
        """Execute the full pipeline and return summary metadata."""
        ...
