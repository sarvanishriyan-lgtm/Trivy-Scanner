# Threat Automation

Enterprise-grade cybersecurity AI automation platform for threat intelligence ingestion, relevance filtering, detection engineering, and validation pipelines.

## Architecture

Modular, semi-AI-agnostic design supporting pluggable LLM backends (Ollama, vLLM) and future Kubernetes deployment.

| Module | Responsibility |
|--------|----------------|
| `ingestion/` | RSS and external threat feed ingestion |
| `relevance_engine/` | Threat relevance scoring and filtering |
| `detection_engine/` | Sigma and detection rule generation |
| `validation_pipeline/` | Schema and rule validation |
| `feedback_loop/` | Human-in-the-loop and model feedback |
| `orchestration/` | Pipeline coordination and scheduling |
| `models/` | LLM provider abstractions and registry |
| `prompts/` | Versioned prompt templates |
| `schemas/` | Pydantic/data contracts |
| `outputs/` | Generated artifacts (gitignored at runtime) |
| `configs/` | Application configuration |
| `utils/` | Shared utilities (logging, helpers) |

### Model mapping (configurable)

| Role | Default model | Modules |
|------|---------------|---------|
| Ingestion / orchestration / filtering | Gemma 4 E4B | `ingestion`, `orchestration`, `relevance_engine` |
| Detection / validation | Phi-4 | `detection_engine`, `validation_pipeline` |

Replace models via `configs/config.yaml` without code changes.

## Quick start

### Prerequisites

- Python 3.11+
- Docker (optional)
- Ollama or vLLM endpoint (for later phases)

### Local setup

```bash
cd threat-automation
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
cp configs/config.yaml.example configs/config.yaml
```

### Run (scaffolding only — Phase 1)

```bash
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
python -c "from utils.logging import setup_logging; setup_logging()"
```

### Docker

```bash
docker build -f docker/Dockerfile -t threat-automation:latest .
docker run --env-file .env threat-automation:latest
```

## Project layout

```
threat-automation/
├── ingestion/
├── relevance_engine/
├── detection_engine/
├── validation_pipeline/
├── feedback_loop/
├── prompts/
├── models/
├── schemas/
├── outputs/
├── orchestration/
├── docs/
├── tests/
├── docker/
├── configs/
└── utils/
```

## Development

```bash
pip install -r requirements.txt
pytest tests/
```

## Documentation

- [Architecture overview](docs/ARCHITECTURE.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md) — phased delivery (diagram-aligned)
- [Configuration reference](docs/CONFIGURATION.md)

## License

Proprietary — internal use.
