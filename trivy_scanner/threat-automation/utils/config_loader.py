"""Load YAML configuration with environment overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load config from YAML file. Path defaults to CONFIG_PATH env or configs/config.yaml."""
    config_path = Path(
        path or os.getenv("CONFIG_PATH", "configs/config.yaml")
    )
    if not config_path.is_file():
        example = config_path.parent / f"{config_path.name}.example"
        if example.is_file():
            config_path = example
        else:
            return {}

    with config_path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data
