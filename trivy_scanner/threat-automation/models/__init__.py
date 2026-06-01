"""LLM abstractions and model registry."""

from models.base import (
    BaseLLMClient,
    GenerationRequest,
    GenerationResponse,
    ModelRole,
)
from models.registry import ModelRegistry, get_model_for_role

__all__ = [
    "BaseLLMClient",
    "GenerationRequest",
    "GenerationResponse",
    "ModelRole",
    "ModelRegistry",
    "get_model_for_role",
]
