"""Default threat automation pipeline — stub for Phase 2."""

from __future__ import annotations

from typing import Any

from orchestration.base import BasePipeline
from utils.logging import get_logger

logger = get_logger(__name__)


class ThreatPipeline(BasePipeline):
    """Orchestrates modular pipeline stages (Gemma 4 E4B for coordination via config)."""

    def __init__(self, name: str = "default") -> None:
        self.name = name

    def run(self) -> dict[str, Any]:
        logger.info("Pipeline '%s' not implemented (Phase 1 scaffold).", self.name)
        return {"status": "not_implemented", "pipeline": self.name}
