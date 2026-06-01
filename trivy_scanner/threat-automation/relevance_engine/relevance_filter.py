"""Relevance filter implementation — stub for Phase 2."""

from __future__ import annotations

from relevance_engine.base import BaseRelevanceFilter
from schemas.threat import ThreatItem
from utils.logging import get_logger

logger = get_logger(__name__)


class RelevanceFilter(BaseRelevanceFilter):
    """LLM-assisted relevance scoring (Gemma 4 E4B via config)."""

    def __init__(self, min_score: float = 0.6) -> None:
        self.min_score = min_score

    def score(self, item: ThreatItem) -> float:
        logger.debug("Relevance scoring not implemented (Phase 1 scaffold).")
        return 0.0

    def is_relevant(self, item: ThreatItem) -> bool:
        return self.score(item) >= self.min_score
