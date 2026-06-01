"""Threat intelligence data contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ThreatItem(BaseModel):
    """Normalized threat artifact from ingestion."""

    id: str
    title: str
    summary: str = ""
    source: str
    url: str | None = None
    published_at: datetime | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
