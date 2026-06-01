# Repository layout

## Two sibling products

| Path | Stack | Root `pip install -e .`? |
|------|--------|----------------------------|
| **`trivy_scanner/`** | Flask dashboard + ECR fetch + Trivy scanner + Docker/K8s + architecture doc | **Yes** (uses repo-root `pyproject.toml`) |
| **`trivy-automation/`** | FastAPI + Jinja2 (`trivy_automation.*`) | **No** — `cd trivy-automation && pip install -e .` |

---

## Directory tree

```
Trivy_dashboard/
├── README.md
├── pyproject.toml              # Installs trivy_scanner.* only
├── docs/
│   └── STRUCTURE.md            # This file
├── trivy_scanner/              # === Flask Trivy scanner (single product folder) ===
│   ├── arch.md
│   ├── docker-compose.yml
│   ├── docker/
│   │   ├── README.md
│   │   ├── Dockerfile.dashboard
│   │   ├── Dockerfile.scanner
│   │   └── scanner-entrypoint.sh
│   ├── deploy/kubernetes/
│   ├── README.md
│   ├── requirements.txt
│   ├── run.py
│   ├── app/
│   ├── scan/
│   ├── scripts/
│   ├── data/
│   ├── output/
│   └── …
└── trivy-automation/           # === FastAPI automation (other folder) ===
    ├── pyproject.toml
    └── …
```

## Conventions

- **Flask phases:** `cd trivy_scanner` (or set `TRIVY_WORKSPACE`).
- **Compose / images:** build context is the **repository root**; compose file lives in **`trivy_scanner/docker-compose.yml`**.
