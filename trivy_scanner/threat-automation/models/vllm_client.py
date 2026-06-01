"""vLLM (OpenAI-compatible) client stub — implementation in a later phase."""

from __future__ import annotations

from models.base import BaseLLMClient, GenerationRequest, GenerationResponse


class VLLMClient(BaseLLMClient):
    """vLLM OpenAI-compatible API client."""

    def __init__(self, base_url: str, api_key: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def generate(self, request: GenerationRequest) -> GenerationResponse:
        raise NotImplementedError("vLLM generation is not implemented in Phase 1.")

    def health_check(self) -> bool:
        return False
