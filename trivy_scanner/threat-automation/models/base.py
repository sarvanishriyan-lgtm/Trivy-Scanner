"""Provider-agnostic LLM interfaces (Ollama, vLLM, future backends)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ModelRole(str, Enum):
    """Logical roles — mapped to concrete models via config."""

    INGESTION = "ingestion"
    ORCHESTRATION = "orchestration"
    RELEVANCE = "relevance"
    DETECTION = "detection"
    VALIDATION = "validation"


@dataclass(frozen=True)
class GenerationRequest:
    """Normalized request across LLM providers."""

    prompt: str
    model: str
    system_prompt: str | None = None
    temperature: float = 0.2
    max_tokens: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GenerationResponse:
    """Normalized response across LLM providers."""

    content: str
    model: str
    raw: dict[str, Any] = field(default_factory=dict)


class BaseLLMClient(ABC):
    """Abstract LLM client — implement for Ollama, vLLM, etc."""

    @abstractmethod
    def generate(self, request: GenerationRequest) -> GenerationResponse:
        """Run a completion. Not implemented in Phase 1."""
        ...

    @abstractmethod
    def health_check(self) -> bool:
        """Return True if the provider endpoint is reachable."""
        ...
