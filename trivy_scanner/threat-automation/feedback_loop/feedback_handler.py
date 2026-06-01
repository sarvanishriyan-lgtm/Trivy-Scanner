"""Feedback handler — stub for a later phase."""

from __future__ import annotations

from typing import Any

from feedback_loop.base import BaseFeedbackHandler
from schemas.detection import DetectionRule
from utils.logging import get_logger

logger = get_logger(__name__)


class FeedbackHandler(BaseFeedbackHandler):
    """In-memory feedback store (replace with persistence later)."""

    def __init__(self) -> None:
        self._store: dict[str, dict[str, Any]] = {}

    def record(self, rule: DetectionRule, feedback: dict[str, Any]) -> None:
        logger.info("Recording feedback for rule %s (scaffold).", rule.rule_id)
        self._store[rule.rule_id] = feedback

    def get_feedback(self, rule_id: str) -> dict[str, Any] | None:
        return self._store.get(rule_id)
