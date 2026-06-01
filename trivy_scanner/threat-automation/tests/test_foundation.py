"""Phase 1 foundation tests — structure and contracts only."""

from __future__ import annotations

from models.base import ModelRole
from models.registry import ModelRegistry
from schemas.detection import DetectionRule
from schemas.threat import ThreatItem
from validation_pipeline.schema_validator import SchemaValidator


def test_threat_item_schema():
    item = ThreatItem(
        id="t-1",
        title="Test threat",
        source="rss",
        url="https://example.com/1",
    )
    assert item.id == "t-1"


def test_model_registry_loads_roles():
    config = {
        "models": {
            "ingestion": {"name": "gemma-4-e4b", "provider": "ollama"},
            "detection": {"name": "phi-4", "provider": "ollama"},
        }
    }
    registry = ModelRegistry(config)
    assert registry.get(ModelRole.INGESTION).name == "gemma-4-e4b"
    assert registry.get(ModelRole.DETECTION).name == "phi-4"


def test_schema_validator_empty_content():
    validator = SchemaValidator()
    rule = DetectionRule(rule_id="r-1", title="Test", content="")
    result = validator.validate(rule)
    assert result.valid is False
    assert result.errors
