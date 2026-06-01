"""Threat feed ingestion."""

from ingestion.base import BaseIngestor
from ingestion.rss_ingestor import RSSIngestor

__all__ = ["BaseIngestor", "RSSIngestor"]
