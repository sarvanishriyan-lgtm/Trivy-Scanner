from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class EcrImageRef(BaseModel):
    """Single tagged image in ECR."""

    repository_name: str
    repository_uri: str
    image_tag: str
    image_digest: str | None = None
    image_uri: str
    environment: str


class ScanRecord(BaseModel):
    """One JSONL line written after each Trivy attempt."""

    schema_version: int = Field(default=1, ge=1)
    scanned_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
    )
    image_uri: str
    repository: str
    environment: str
    image_tag: str
    image_digest: str | None = None
    trivy: dict[str, Any] | None = None
    scan_error: str | None = None

    def to_jsonl_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=False)
