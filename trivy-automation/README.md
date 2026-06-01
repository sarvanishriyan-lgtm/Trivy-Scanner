# trivy-automation

> **This folder** is a **standalone FastAPI + Jinja2** project (`trivy_automation` package, own `pyproject.toml`).  
> It is **not** the Flask app under **`trivy_scanner/`** (sibling folder; root `pip install -e .` installs that package only). See the repository root **`README.md`**.

Python toolkit for **AWS ECR image discovery**, **Trivy scanning**, and a **FastAPI + Jinja2 security dashboard** (Bootstrap 5, Chart.js). Modular layout, suitable for Docker and CI.

## Layout

```
trivy-automation/
├── src/trivy_automation/
│   ├── config.py
│   ├── models.py
│   ├── ecr_discovery.py
│   ├── registry_auth.py
│   ├── trivy_runner.py
│   ├── report_store.py
│   ├── scanner_service.py
│   ├── cli_scan.py
│   └── dashboard/
│       ├── main.py            # ASGI app for Uvicorn
│       ├── web_app.py         # FastAPI factory + static mount
│       ├── routes.py          # HTML + CSV routes
│       ├── service.py         # Report snapshot / view-model
│       ├── charts.py          # Chart.js payloads
│       ├── analytics.py       # JSONL load / flatten / filter
│       ├── cli.py             # `trivy-dashboard` (Uvicorn)
│       ├── templates/         # Jinja2 (extends base.html)
│       └── static/            # app.css
├── data/                      # Default JSONL report (gitignored)
├── docker/
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

## Prerequisites

- Python 3.10+
- AWS credentials for Phase 1 (`ecr:DescribeRepositories`, `ecr:DescribeImages`, `ecr:GetAuthorizationToken`, STS)
- [Trivy](https://github.com/aquasecurity/trivy) on `PATH` and Docker + AWS CLI for private ECR pulls (Phase 1)

## Install

```bash
cd trivy-automation
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

Copy `.env.example` to `.env` and set `AWS_REGION`, optional `AWS_PROFILE`, and `ECR_ENV_PREFIXES` (e.g. `staging/,dev/,prod/`).

## Phase 1 — Scanner

ECR repositories are matched by **name prefix**. Each **tagged** image is scanned with:

`trivy image --format json --quiet <image_uri>`

Results append as **JSON Lines** to `REPORT_PATH` (default `data/scans.jsonl`).

```bash
trivy-scan --list-only
trivy-scan
trivy-scan -v
```

## Phase 2 — Dashboard

**FastAPI** serves HTML from **Jinja2** templates, **Bootstrap 5** (CDN) for layout, and **Chart.js** (CDN) for charts. Query parameters drive filters; **CSV export** repeats the same query string.

```bash
trivy-dashboard
# equivalent:
uvicorn trivy_automation.dashboard.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/`. Optional: `HOST`, `PORT`, `UVICORN_RELOAD`, `REPORT_PATH` (also overridable per request via `?report=`).

Health check: `GET /health`.

## Docker

```bash
docker compose up dashboard
# scanner (Docker socket + AWS); profile "scan"
docker compose --profile scan run --rm scanner
```

Dashboard listens on **8000** inside the container.

## JSONL schema (per line)

Each line is a `ScanRecord`: metadata plus either `trivy` (full Trivy JSON) or `scan_error` (string).

## License

Use and adapt within your organization as needed.
