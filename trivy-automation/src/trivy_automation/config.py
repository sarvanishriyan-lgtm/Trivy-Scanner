from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    aws_region: str = Field(default="us-east-1")
    aws_profile: str | None = Field(default=None)

    ecr_env_prefixes: str = Field(
        default="staging/,dev/,prod/",
        description="Comma-separated ECR repository name prefixes.",
    )

    report_path: Path = Field(default=Path("data/scans.jsonl"))

    trivy_binary: str = Field(default="trivy")
    trivy_timeout_sec: int = Field(default=600, ge=1)

    skip_ecr_docker_login: bool = Field(default=False)

    def prefix_list(self) -> list[str]:
        parts = [p.strip() for p in self.ecr_env_prefixes.split(",") if p.strip()]
        normalized: list[str] = []
        for p in parts:
            normalized.append(p if p.endswith("/") else f"{p}/")
        return normalized


@lru_cache
def get_settings() -> Settings:
    # Pydantic reads .env for Settings fields only; boto3 reads os.environ. Load .env first so
    # AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_PROFILE etc. in .env are visible to boto3.
    load_dotenv(dotenv_path=Path(".env"), override=False)
    return Settings()
