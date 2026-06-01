# Configuration

## Files

| File | Purpose |
|------|---------|
| `.env` | Secrets and runtime overrides (not committed) |
| `.env.example` | Template for environment variables |
| `configs/config.yaml` | Primary application config (not committed) |
| `configs/config.yaml.example` | Committed template |

## Setup

```bash
cp .env.example .env
cp configs/config.yaml.example configs/config.yaml
```

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `APP_ENV` | Environment name | `development` |
| `LOG_LEVEL` | Logging level | `INFO` |
| `LOG_FORMAT` | `json` or `text` | `json` |
| `CONFIG_PATH` | Path to YAML config | `configs/config.yaml` |
| `LLM_PROVIDER` | `ollama` or `vllm` | from YAML |
| `OLLAMA_BASE_URL` | Ollama API base | `http://localhost:11434` |
| `VLLM_BASE_URL` | vLLM OpenAI-compatible API | `http://localhost:8000/v1` |

## Model mapping

Edit the `models` section in `config.yaml`:

```yaml
models:
  detection:
    name: phi-4
    provider: ollama
```

Modules resolve models via `models.registry.ModelRegistry` — never import model names directly in pipeline code.
