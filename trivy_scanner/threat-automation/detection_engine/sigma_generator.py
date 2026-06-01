"""Sigma rule generator — stub for Phase 2."""

from __future__ import annotations

from detection_engine.base import BaseDetectionGenerator
from schemas.detection import DetectionRule
from schemas.threat import ThreatItem
from utils.logging import get_logger

logger = get_logger(__name__)


class SigmaGenerator(BaseDetectionGenerator):
    """Generate Sigma rules (Phi-4 via config)."""

    def generate(self, threat: ThreatItem) -> DetectionRule:
        logger.info("Sigma generation not implemented (Phase 1 scaffold).")
        raise NotImplementedError("Sigma generation is not implemented in Phase 1.")
