# Architecture: Trivy Dashboard

This document describes how the **Trivy vulnerability dashboard** fits together: data sources, processes, the web application, and how container and Kubernetes deployments share storage.

## Purpose

The system **discovers container images** (AWS ECR), **scans them with [Trivy](https://github.com/aquasecurity/trivy)** into JSON reports, and **serves a Flask UI** that reads those reports from disk. There is no database; the filesystem (or a mounted volume) is the source of truth.

## High-level architecture

```mermaid
flowchart LR
  subgraph ingest["Ingestion"]
    AWS[AWS ECR APIs]
    F[fetch_ecr_images.py]
    AWS --> F
    F --> IM[(images.json)]
  end

  subgraph scan["Scanning"]
    IM --> S[scan/scan_images.py]
    S --> T[Trivy CLI]
    T --> JSON[(output / profile / YYYYMMDD_scanNN / repo / *.json)]
  end

  subgraph view["Dashboard"]
    JSON --> R[routes.py]
    R --> API[JSON APIs]
    R --> UI[dashboard.html + static/js]
    API --> UI
  end
```

**Separation of roles:** ingestion and scanning are **batch scripts**; the dashboard is a **long-running web process**. They coordinate only through **agreed paths** on disk (and optional environment variables).

## Repository layout

| Area | Role |
|------|------|
| **Repository root** | `pyproject.toml` — install with `pip install -e .` from here (Flask package only). |
| **`trivy_scanner/`** (this tree) | Python package `trivy_scanner` (dashboard + Phase 1/2) **and** `docker/`, `docker-compose.yml`, `deploy/kubernetes/`, this `arch.md`. |
| **`trivy_scanner/app/`** | Flask app: factory, blueprint, templates, static assets. |
| **`trivy_scanner/scripts/`** | `fetch_ecr_images.py` (Phase 1). |
| **`trivy_scanner/scan/`** | `scan_images.py` (Phase 2 — Trivy). |
| **`trivy-automation/`** (sibling folder) | Separate FastAPI project (own `pyproject.toml`; not installed from root). |

## Phased pipeline

### Phase 1 — Image inventory (`fetch_ecr_images.py`)

- Uses **AWS CLI** (`aws ecr describe-repositories`, `describe-images`) with optional `--profile` / `--region`.
- **Default inventory:** for each repository, select one manifest — **prefer tag `latest`** (newest **`imagePushedAt`** among manifests tagged `latest`), **else** the manifest with the newest **`imagePushedAt`**. Then **dedupe by `imageDigest`** so **`images.json`** lists unique scan targets only (each row includes **`image_digest`**, **`image_pushed_at`**).
- **`--all-tags`:** legacy mode — one row per tag (large list); use only if you need every tag in **`images.json`**.
- Writes **`data/images.json`**.
- With **`TRIVY_WORKSPACE`** set, output is **`$TRIVY_WORKSPACE/data/images.json`** so scanners and dashboards can share a volume.

### Phase 2 — Scanning (`scan/scan_images.py`)

- Reads **`images.json`** (path resolved like Phase 1 when `TRIVY_WORKSPACE` is set).
- **`--latest-per-repository`** / **`--per-ecr-image`**: optional extra filters when **`images.json`** was built with **`--all-tags`** (legacy); default fetch already emits one target per repo + digest dedupe.
- For **private ECR** URIs (`<acct>.dkr.ecr.<region>.amazonaws.com/...`), runs **`aws ecr get-login-password`** and **`docker login`** per distinct registry (same AWS profile sources as Phase 1) unless disabled with **`--no-ecr-login`**.
- For each image, runs **`trivy image --format json --output <file>`** (subprocess), with a thread pool (`--max-workers`).
- Each scanner invocation creates a dated run folder **`output/<SCAN_PROFILE>/<YYYYMMDD_scanNN>/`** (UTC date + incrementing scan number) and writes one JSON file per image under **`…/<run_id>/<repository>/`**. Override with **`SCAN_RUN_ID`**, **`--scan-run-id`**, or legacy flat layout via **`SCAN_NO_NEW_RUN_FOLDER=1`** / **`--no-new-run-folder`**.
- **`SCAN_PROFILE`** defaults to `dev` (must match the dashboard’s `profile` query when using shared storage).
- Failures may produce JSON containing **`scan_error`**; the dashboard skips those files when loading.

### Phase 3 — Dashboard (Flask)

- **`create_app()`** (`app/__init__.py`) builds the Flask app, enables **CORS**, registers a single blueprint from **`routes.py`**.
- **`app.py`** exposes module-level **`app`** for Gunicorn / `flask` CLI / console entry **`trivy-dashboard`** (`pyproject.toml` → `trivy_scanner.app.app:app`).

## Web application structure

```text
Browser
   │  HTTP
   ▼
Flask (main_bp)
   ├── GET  /                     → dashboard.html (SPA-style shell)
   ├── GET  /api/profiles         → subdirs of output/ as environments
   ├── GET  /api/vulnerabilities  → filtered, paginated vuln list
   ├── GET  /api/stats            → aggregates for charts/cards
   └── GET  /api/cve/<cve_id>     → CVE detail across images
```

The UI in **`static/js/dashboard.js`** loads stats and vulnerabilities, handles profile switching, pagination, and search. Server routes are defined in **`routes.py`**.

### Data loading (`load_vulnerabilities`)

- **Output root:** `TRIVY_WORKSPACE/output` if `TRIVY_WORKSPACE` is set; otherwise **`trivy_scanner/output`** on disk (this folder; import name remains `trivy_scanner`).
- **Profile + scan run:** `output/<profile>/<YYYYMMDD_scanNN>/**/*.json` when run folders exist (dashboard defaults to the **latest** run; `?run=` selects another). Legacy layout without run folders still uses `output/<profile>/**/*.json`.

## Shared workspace contract

For **Docker Compose** or **Kubernetes**, the scanner and dashboard use the same logical disk:

| Variable | Meaning |
|----------|---------|
| **`TRIVY_WORKSPACE`** | Root for shared data (e.g. `/data` in containers). |
| **`SCAN_PROFILE`** | Subfolder under `output/` for scans (`scan/scan_images.py`); dashboard uses the same name via `?profile=`. |
| **`SCAN_RUN_ID`** | Optional fixed run folder `YYYYMMDD_scanNN` under `output/<SCAN_PROFILE>/`. If unset, each run allocates a new folder. |
| **`SCAN_NO_NEW_RUN_FOLDER`** | If `1`, write reports directly under `output/<SCAN_PROFILE>/` (no dated run subfolder). |

Typical layout on the volume:

```text
$TRIVY_WORKSPACE/
├── data/
│   └── images.json          # Phase 1
└── output/
    └── <profile>/           # Phase 2
        └── <YYYYMMDD_scanNN>/   # one folder per scanner run (e.g. 20250421_scan01)
            └── <repository>/
                └── <image>.json # Trivy JSON per image
```

The **dashboard** mounts this volume **read-only**; the **scanner** job mounts it **read-write**.

## Deployment patterns

### Local development

- From repo root: **`pip install -e .`**, then **`trivy-dashboard`** or **`python trivy_scanner/run.py`** (see README).
- Scripts assume cwd or paths relative to **`trivy_scanner/`** when not using `TRIVY_WORKSPACE`.

### Docker Compose (`trivy_scanner/docker-compose.yml`)

- **dashboard:** build context repo root, `trivy_scanner/docker/Dockerfile.dashboard`, Gunicorn serves **`trivy_scanner.app.app:app`**, volume at `/data` read-only.
- **scanner** (profile `scan`): same volume read-write; entrypoint runs Phase 1 then Phase 2 (`trivy_scanner/docker/scanner-entrypoint.sh` in repo; copied into the image).

### Kubernetes (examples under `deploy/kubernetes/`)

- **PVC** `trivy-workspace` — shared by CronJob (scanner) and Deployment (dashboard).
- **CronJob** `trivy-scanner` — periodic Phase 1 + 2; configure AWS (e.g. IRSA) and image registry paths.
- **Deployment** `trivy-dashboard` — one replica, `TRIVY_WORKSPACE=/data`, volume read-only, Service exposes port 5000.

## External dependencies

| Dependency | Used by |
|------------|---------|
| **AWS CLI** | `fetch_ecr_images.py`; `scan_images.py` for **`ecr get-login-password`** when scanning private ECR |
| **Trivy** | `scan/scan_images.py` |
| **Docker daemon** (optional locally) | `scan/scan_images.py` checks / starts Docker on macOS unless **`SKIP_DOCKER_CHECK=1`** (used in containers where Trivy runs without that check) |
| **Docker / containerd flakes** | Retries on matching stderr; **`SCAN_SERIAL_TRIVY=1`** / **`--serial-trivy`** serializes Trivy calls. Non-default sockets: **`DOCKER_HOST`**, **`CONTAINERD_ADDRESS`**. |

## Technology stack

- **Backend:** Python 3.8+, Flask, Flask-CORS, Pandas (and related stack in `pyproject.toml`).
- **Frontend:** Server-rendered shell + vanilla JS/CSS in `app/static` and `app/templates`.
- **Packaging:** Setuptools via **`pyproject.toml`** at repo root; import path **`trivy_scanner.*`**.

## Design notes

- **Stateless app server:** all scan state is on disk; scaling out would require shared storage or a different backend.
- **Profiles** map to directory names under `output/`; no schema migration — adding a profile is creating a new subtree and selecting it in the UI.
- **Security:** in production, restrict who can read scan JSON (credentials, internal image names); use IRSA or short-lived credentials for ECR from the scanner job, not long-lived keys in images when avoidable.
