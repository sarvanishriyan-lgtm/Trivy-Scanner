"""RSS feed ingestor — stub for Phase 2."""

from __future__ import annotations

from typing import Iterator

from ingestion.base import BaseIngestor
from schemas.threat import ThreatItem
from utils.logging import get_logger

logger = get_logger(__name__)


class RSSIngestor(BaseIngestor):
    """Ingest threats from RSS/Atom feeds."""

    def __init__(self, feed_urls: list[str] | None = None) -> None:
        self.feed_urls = feed_urls or []

    def fetch(self) -> Iterator[ThreatItem]:
        logger.info("RSS ingestor fetch not implemented (Phase 1 scaffold).")
        return iter([])

    def validate_config(self) -> bool:
        return bool(self.feed_urls)
