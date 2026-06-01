from __future__ import annotations

import logging
from typing import Iterable

import boto3
from botocore.config import Config as BotoConfig

from trivy_automation.models import EcrImageRef

logger = logging.getLogger(__name__)


def _normalize_prefixes(prefixes: Iterable[str]) -> list[str]:
    out: list[str] = []
    for p in prefixes:
        s = (p or "").strip()
        if not s:
            continue
        out.append(s if s.endswith("/") else f"{s}/")
    return out


def _repository_matches(name: str, prefixes: list[str]) -> bool:
    return any(name.startswith(p) for p in prefixes)


def _environment_from_repository(repository_name: str) -> str:
    head = repository_name.split("/", 1)[0].strip().lower()
    return head or "unknown"


def discover_ecr_images(
    *,
    region: str,
    profile: str | None,
    raw_prefixes: Iterable[str],
) -> list[EcrImageRef]:
    """List all tagged images for repositories whose names start with configured prefixes."""
    prefixes = _normalize_prefixes(raw_prefixes)
    if not prefixes:
        raise ValueError("At least one ECR repository prefix is required.")

    session_kw: dict = {}
    if profile:
        session_kw["profile_name"] = profile
    session = boto3.Session(**session_kw)
    boto_cfg = BotoConfig(retries={"max_attempts": 10, "mode": "standard"})
    ecr = session.client("ecr", region_name=region, config=boto_cfg)

    matched: list[dict] = []
    repo_paginator = ecr.get_paginator("describe_repositories")
    for page in repo_paginator.paginate():
        for r in page.get("repositories", []) or []:
            name = r.get("repositoryName") or ""
            if not name or not _repository_matches(name, prefixes):
                continue
            matched.append(r)

    matched.sort(key=lambda x: x.get("repositoryName", ""))
    logger.info("Found %d repositories matching prefixes %s", len(matched), prefixes)

    refs: list[EcrImageRef] = []
    for r in matched:
        repository_name = r["repositoryName"]
        repository_uri = r.get("repositoryUri")
        if not repository_uri:
            logger.warning("Skipping %s: missing repositoryUri", repository_name)
            continue
        environment = _environment_from_repository(repository_name)
        img_paginator = ecr.get_paginator("describe_images")
        for page in img_paginator.paginate(
            repositoryName=repository_name,
            filter={"tagStatus": "TAGGED"},
        ):
            for detail in page.get("imageDetails", []) or []:
                tags = detail.get("imageTags") or []
                digest = detail.get("imageDigest")
                for tag in tags:
                    refs.append(
                        EcrImageRef(
                            repository_name=repository_name,
                            repository_uri=repository_uri,
                            image_tag=tag,
                            image_digest=digest,
                            image_uri=f"{repository_uri}:{tag}",
                            environment=environment,
                        ),
                    )

    logger.info("Discovered %d tagged images", len(refs))
    return refs
