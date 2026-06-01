from __future__ import annotations

import json
import logging
import subprocess
from typing import Any

logger = logging.getLogger(__name__)


def run_trivy_image(
    image_uri: str,
    *,
    trivy_binary: str = "trivy",
    timeout_sec: int = 600,
) -> tuple[dict[str, Any] | None, str | None]:
    """
    Run ``trivy image --format json`` for a single image reference.

    Returns ``(parsed_json, None)`` on success, or ``(None, error_message)`` on failure.
    """
    cmd = [
        trivy_binary,
        "image",
        "--format",
        "json",
        "--quiet",
        image_uri,
    ]
    logger.info("Running: %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except FileNotFoundError:
        return None, f"Trivy binary not found: {trivy_binary!r}"
    except subprocess.TimeoutExpired:
        return None, f"Trivy timed out after {timeout_sec}s"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit code {proc.returncode}"
        return None, err

    raw = (proc.stdout or "").strip()
    if not raw:
        return None, "Trivy produced empty stdout"

    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        tail = raw[-400:] if len(raw) > 400 else raw
        return None, f"Invalid JSON from Trivy: {exc}; tail={tail!r}"
