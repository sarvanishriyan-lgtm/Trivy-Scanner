"""Ollama LLM client stub — implementation in a later phase."""

from __future__ import annotations

from models.base import BaseLLMClient, GenerationRequest, GenerationResponse


class OllamaClient(BaseLLMClient):
    """Ollama-backed LLM client."""

    def __init__(self, base_url: str = "http://localhost:11434") -> None:
        self.base_url = base_url.rstrip("/")

    def generate(self, request: GenerationRequest) -> GenerationResponse:
        raise NotImplementedError("Ollama generation is not implemented in Phase 1.")

    def health_check(self) -> bool:
        return False
