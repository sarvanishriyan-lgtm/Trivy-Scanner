from __future__ import annotations

import logging
import subprocess

logger = logging.getLogger(__name__)


def registry_host_from_repository_uri(repository_uri: str) -> str:
    """ECR repositoryUri is like ``account.dkr.ecr.region.amazonaws.com/repo/path``."""
    host, sep, _rest = repository_uri.partition("/")
    if not sep:
        raise ValueError(f"Unexpected repositoryUri (no '/'): {repository_uri!r}")
    return host


def docker_login_ecr(*, registry_host: str, region: str, profile: str | None) -> None:
    """Authenticate Docker against ECR (required for ``trivy image`` on private ECR refs)."""
    aws_cmd = ["aws"]
    if profile:
        aws_cmd += ["--profile", profile]
    aws_cmd += ["ecr", "get-login-password", "--region", region]

    proc = subprocess.run(aws_cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"aws ecr get-login-password failed ({proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}",
        )
    password = proc.stdout.strip()
    login = subprocess.run(
        ["docker", "login", "--username", "AWS", "--password-stdin", registry_host],
        input=password + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if login.returncode != 0:
        raise RuntimeError(
            f"docker login failed ({login.returncode}): "
            f"{login.stderr.strip() or login.stdout.strip()}",
        )
    logger.info("Docker authenticated to %s", registry_host)
