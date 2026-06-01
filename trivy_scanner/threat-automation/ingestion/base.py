"""Ingestion abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator

from schemas.threat import ThreatItem


class BaseIngestor(ABC):
    """Abstract threat feed ingestor."""

    @abstractmethod
    def fetch(self) -> Iterator[ThreatItem]:
        """Yield normalized threat items from the source."""
        ...

    @abstractmethod
    def validate_config(self) -> bool:
        """Return True if ingestor configuration is valid."""
        ...
