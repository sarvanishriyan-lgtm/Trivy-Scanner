"""Detection rule data contracts."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class DetectionRule(BaseModel):
    """Normalized detection rule (e.g. Sigma) output."""

    rule_id: str
    title: str
    format: str = "sigma"
    content: str
    threat_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
