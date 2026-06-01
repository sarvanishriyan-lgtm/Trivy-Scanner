"""Schema-based rule validator — stub for Phase 2."""

from __future__ import annotations

from validation_pipeline.base import BaseValidator, ValidationResult
from schemas.detection import DetectionRule
from utils.logging import get_logger

logger = get_logger(__name__)


class SchemaValidator(BaseValidator):
    """Validate detection rules against schemas (Phi-4 via config)."""

    def __init__(self, strict: bool = True) -> None:
        self.strict = strict

    def validate(self, rule: DetectionRule) -> ValidationResult:
        logger.debug("Schema validation not implemented (Phase 1 scaffold).")
        if not rule.content.strip():
            return ValidationResult(valid=False, errors=["Rule content is empty."])
        return ValidationResult(valid=True)
