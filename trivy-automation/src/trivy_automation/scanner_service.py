from __future__ import annotations

import logging

from trivy_automation.config import Settings, get_settings
from trivy_automation.ecr_discovery import discover_ecr_images
from trivy_automation.models import EcrImageRef, ScanRecord
from trivy_automation.registry_auth import docker_login_ecr, registry_host_from_repository_uri
from trivy_automation.report_store import append_scan_record
from trivy_automation.trivy_runner import run_trivy_image

logger = logging.getLogger(__name__)


class ScannerService:
    """Phase 1: discover ECR images by prefix, scan with Trivy, append JSONL report."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def list_images(self) -> list[EcrImageRef]:
        prefixes = self._prefix_tokens()
        return discover_ecr_images(
            region=self.settings.aws_region,
            profile=self.settings.aws_profile,
            raw_prefixes=prefixes,
        )

    def _prefix_tokens(self) -> list[str]:
        return [p.strip() for p in self.settings.ecr_env_prefixes.split(",") if p.strip()]

    def _ensure_ecr_login(self, images: list[EcrImageRef]) -> None:
        if self.settings.skip_ecr_docker_login or not images:
            return
        host = registry_host_from_repository_uri(images[0].repository_uri)
        docker_login_ecr(
            registry_host=host,
            region=self.settings.aws_region,
            profile=self.settings.aws_profile,
        )

    def scan_all(self) -> tuple[int, int]:
        """
        Scan every discovered image; append one JSONL record per image.

        Returns ``(success_count, failure_count)``.
        """
        s = self.settings
        images = self.list_images()
        if not images:
            logger.warning("No images matched prefixes %s", self._prefix_tokens())
            return 0, 0

        self._ensure_ecr_login(images)

        ok = 0
        fail = 0
        for ref in images:
            trivy_json, err = run_trivy_image(
                ref.image_uri,
                trivy_binary=s.trivy_binary,
                timeout_sec=s.trivy_timeout_sec,
            )
            record = ScanRecord(
                image_uri=ref.image_uri,
                repository=ref.repository_name,
                environment=ref.environment,
                image_tag=ref.image_tag,
                image_digest=ref.image_digest,
                trivy=trivy_json,
                scan_error=err,
            )
            append_scan_record(s.report_path, record)
            if err:
                fail += 1
                logger.error("Scan failed for %s: %s", ref.image_uri, err)
            else:
                ok += 1
                logger.info("Scan OK: %s", ref.image_uri)

        return ok, fail
