"""Role-to-model mapping from configuration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from models.base import ModelRole
from utils.config_loader import load_config


@dataclass(frozen=True)
class ModelSpec:
    """Resolved model assignment for a pipeline role."""

    role: ModelRole
    name: str
    provider: str


class ModelRegistry:
    """Loads and resolves model assignments per role from config."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = config if config is not None else load_config()
        self._models: dict[str, dict[str, str]] = self._config.get("models", {})

    def get(self, role: ModelRole) -> ModelSpec:
        entry = self._models.get(role.value, {})
        return ModelSpec(
            role=role,
            name=entry.get("name", "unknown"),
            provider=entry.get("provider", "ollama"),
        )

    def all_roles(self) -> list[ModelSpec]:
        return [self.get(role) for role in ModelRole]


def get_model_for_role(role: ModelRole, config: dict[str, Any] | None = None) -> ModelSpec:
    """Convenience accessor for a single role."""
    return ModelRegistry(config).get(role)
