# Trivy Dashboard (repository root)

This repository has **two sibling folders** — one product per folder:

| Folder | What it is |
|--------|------------|
| **`trivy_scanner/`** | **Everything for the Flask Trivy dashboard:** Python package (`trivy_scanner.*`), Phase 1/2 scripts, **`docker/`**, **`deploy/`**, **`docker-compose.yml`**, and **`arch.md`**. Installed from here with root **`pyproject.toml`**. |
| **`trivy-automation/`** | **Separate FastAPI + Jinja2** automation toolkit (`trivy_automation`). Own **`pyproject.toml`** — install only from inside that folder. |

**Install (Flask app):** from this directory, `pip install -e .` then `trivy-dashboard`.

**Run phases / Docker:** use **`trivy_scanner/`** as the working tree (see **`trivy_scanner/README.md`**).

**Docker Compose (Flask stack):**

```bash
docker compose -f trivy_scanner/docker-compose.yml up -d
docker compose -f trivy_scanner/docker-compose.yml --profile scan run --rm scanner
```

See **`docs/STRUCTURE.md`** for a directory tree, **`trivy_scanner/arch.md`** for the in-tree architecture note, and **`SYSTEM_DESIGN_AND_ARCHITECTURE.md`** for the full system design document.
