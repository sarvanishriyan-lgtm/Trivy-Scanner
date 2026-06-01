"""Application entry point — foundation bootstrap only."""

from __future__ import annotations

import os

from dotenv import load_dotenv

from models.registry import ModelRegistry
from orchestration.pipeline import ThreatPipeline
from utils.logging import get_logger, setup_logging

load_dotenv()


def bootstrap() -> None:
    """Initialize logging and print resolved model mapping."""
    setup_logging(
        level=os.getenv("LOG_LEVEL", "INFO"),
        fmt=os.getenv("LOG_FORMAT", "json"),
    )
    logger = get_logger(__name__)
    registry = ModelRegistry()
    for spec in registry.all_roles():
        logger.info(
            "Model role configured",
            extra={
                "component": "bootstrap",
                "role": spec.role.value,
                "model": spec.name,
                "provider": spec.provider,
            },
        )


def main() -> None:
    bootstrap()
    pipeline = ThreatPipeline()
    pipeline.run()


if __name__ == "__main__":
    main()
