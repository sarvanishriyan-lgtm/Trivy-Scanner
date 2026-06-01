# Architecture

## Design principles

1. **Modular packages** — Each pipeline stage is an isolated Python package with abstract base classes.
2. **Semi-AI-agnostic** — LLM access goes through `models.base.BaseLLMClient`; concrete providers live in `models/`.
3. **Config-driven models** — Role-to-model mapping in `configs/config.yaml`; no hardcoded model logic in business modules.
4. **Contract-first** — `schemas/` defines Pydantic models shared across stages.
5. **Container-ready** — Non-root Docker image, structured JSON logging, env-based configuration for Kubernetes.

## Data flow (planned)

```
RSS / feeds → ingestion → relevance_engine → detection_engine → validation_pipeline → outputs
                                    ↑                                    ↓
                              orchestration ←────────────────── feedback_loop
```

## Model roles

| Role | Default model | Typical use |
|------|---------------|-------------|
| ingestion | Gemma 4 E4B | Normalize and enrich feed items |
| orchestration | Gemma 4 E4B | Pipeline coordination |
| relevance | Gemma 4 E4B | Score threat relevance |
| detection | Phi-4 | Generate Sigma / detection rules |
| validation | Phi-4 | Validate and refine rules |

Swap any model by editing `models.*` in configuration.

## Extension points

- **New ingestor**: subclass `ingestion.base.BaseIngestor`
- **New LLM provider**: subclass `models.base.BaseLLMClient`, register in `models/provider_factory.py`
- **New rule format**: subclass `detection_engine.base.BaseDetectionGenerator`
- **New validator**: subclass `validation_pipeline.base.BaseValidator`

## Phase 1 scope

Repository structure, interfaces, configuration templates, logging, and Docker foundation only. No live RSS, LLM calls, or pipeline execution.

## Implementation roadmap

See [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) for the full phased plan (Phases 2–8), diagram mapping, testing strategy, and exit criteria.
