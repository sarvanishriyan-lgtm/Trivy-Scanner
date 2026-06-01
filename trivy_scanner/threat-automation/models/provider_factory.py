"""Factory for LLM clients — decouples modules from provider implementation."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from models.base import BaseLLMClient
from models.ollama_client import OllamaClient
from models.vllm_client import VLLMClient
from utils.config_loader import load_config

if TYPE_CHECKING:
    pass


def create_llm_client(provider: str | None = None) -> BaseLLMClient:
    """Instantiate LLM client from env or config. No hardcoded model names."""
    cfg = load_config()
    llm_cfg = cfg.get("llm", {})
    name = (provider or os.getenv("LLM_PROVIDER") or llm_cfg.get("provider", "ollama")).lower()

    if name == "ollama":
        base = os.getenv(
            "OLLAMA_BASE_URL",
            llm_cfg.get("ollama", {}).get("base_url", "http://localhost:11434"),
        )
        return OllamaClient(base_url=base)

    if name in ("vllm", "openai_compatible"):
        vllm = llm_cfg.get("vllm", {})
        return VLLMClient(
            base_url=os.getenv("VLLM_BASE_URL", vllm.get("base_url", "http://localhost:8000/v1")),
            api_key=os.getenv("VLLM_API_KEY", vllm.get("api_key", "")),
        )

    raise ValueError(f"Unsupported LLM provider: {name}")
