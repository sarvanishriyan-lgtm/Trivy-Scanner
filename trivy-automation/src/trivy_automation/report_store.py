from __future__ import annotations

import json
import logging
from pathlib import Path

from trivy_automation.models import ScanRecord

logger = logging.getLogger(__name__)


def append_scan_record(path: Path, record: ScanRecord) -> None:
    """Append one JSON line to the report file (durable, append-only audit trail)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = record.to_jsonl_dict()
    line = json.dumps(payload, default=str, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
    logger.debug("Appended scan record for %s", record.image_uri)
