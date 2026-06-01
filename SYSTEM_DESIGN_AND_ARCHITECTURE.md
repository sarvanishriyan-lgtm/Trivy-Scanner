# System design and architecture

This document describes the **Trivy Dashboard** monorepo: purpose, components, data flow, deployment, and how the pieces fit together. For day-to-day commands, see the root **`README.md`** and **`trivy_scanner/README.md`**. The **`trivy_scanner/arch.md`** file stays aligned with this narrative and may carry small deltas over time.

---

## 1. Purpose

The system **discovers container images** in **AWS ECR**, **scans them with [Trivy](https://github.com/aquasecurity/trivy)** into JSON reports, and **serves a Flask web UI** that reads those reports from disk.

**There is no application database.** The filesystem (or a shared mounted volume) is the source of truth for inventory and scan results.

---

## 2. Repository products

| Path | Role | Install |
|------|------|---------|
| **`trivy_scanner/`** | Flask dashboard, Phase 1 (ECR fetch), Phase 2 (Trivy), Docker/K8s assets, **`arch.md`** | From repo root: **`pip install -e .`** (root **`pyproject.toml`**) |
| **`trivy-automation/`** | Separate **FastAPI + Jinja2** project | **`cd trivy-automation && pip install -e .`** only |

This document focuses on **`trivy_scanner`**. **`trivy-automation`** is a sibling product with its own lifecycle.

---

## 3. High-level architecture

```mermaid
flowchart LR
  subgraph ingest["Phase 1 — Ingestion"]
    AWS[AWS ECR APIs]
    F[scripts/fetch_ecr_images.py]
    AWS --> F
    F --> IM[(data/images.json)]
  end

  subgraph scan["Phase 2 — Scanning"]
    IM --> S[scan/scan_images.py]
    S --> T[Trivy CLI]
    T --> JSON[(output / profile / YYYYMMDD_scanNN / repo / *.json)]
  end

  subgraph view["Phase 3 — Dashboard"]
    JSON --> R[app/routes.py]
    R --> API[JSON APIs]
    R --> UI[templates + static/js]
    API --> UI
  end
```

**Separation of concerns**

- **Batch:** Phase 1 and Phase 2 are scripts (CLI, CronJob, or Compose one-off).
- **Online:** Phase 3 is a long-running Flask process (dev server or Gunicorn).
- **Coordination:** Only through **agreed paths** on disk and a small set of **environment variables** (`TRIVY_WORKSPACE`, `SCAN_PROFILE`, etc.).

---

## 4. Phased pipeline

### Phase 1 — Image inventory (`trivy_scanner/scripts/fetch_ecr_images.py`)

| Aspect | Behavior |
|--------|------------|
| **Mechanism** | AWS CLI: `ecr describe-repositories`, `ecr describe-images` (tagged images). |
| **Auth** | Profile resolution: `--profile`, `AWS_PROFILE`, `trivy_scanner/config/aws_profile`, config heuristics, or STS probe. Optional `--sso-login`. |
| **Default inventory** | Per repository: prefer manifest with tag **`latest`** (newest `imagePushedAt` among those); else newest **`imagePushedAt`**. Then **dedupe by `imageDigest`**. |
| **Legacy** | **`--all-tags`**: one row per tag (large `images.json`). |
| **Output** | **`data/images.json`** (or **`$TRIVY_WORKSPACE/data/images.json`**). |
| **Telemetry** | Stderr summary: repositories found, selected per-repo targets, unique rows after digest dedupe. |

### Phase 2 — Scanning (`trivy_scanner/scan/scan_images.py`)

| Aspect | Behavior |
|--------|------------|
| **Input** | `images.json` (path respects `TRIVY_WORKSPACE` like Phase 1). |
| **ECR** | Optional `aws ecr get-login-password` + `docker login` per distinct private registry (`--no-ecr-login` to skip). |
| **Execution** | `trivy image --format json --output <file>` per target; **`ThreadPoolExecutor`** (`--max-workers`). Retries on stderr patterns suggesting Docker/containerd/registry flake; optional **`--serial-trivy`** / **`SCAN_SERIAL_TRIVY`**. |
| **Output layout** | **`output/<SCAN_PROFILE>/<YYYYMMDD_scanNN>/<repository>/<sanitized_uri>.json`**. Each run allocates a new **`YYYYMMDD_scanNN`** folder (UTC) unless flat mode. |
| **Failures** | JSON may contain **`scan_error`**; dashboard ignores those blobs when aggregating. |

### Phase 3 — Dashboard (`trivy_scanner/app/`)

| Aspect | Behavior |
|--------|------------|
| **Framework** | Flask, **`create_app()`** factory, CORS, blueprint **`routes.py`**. |
| **Entry** | Console script **`trivy-dashboard`** → **`trivy_scanner.app.app:app`**; or **`python trivy_scanner/run.py`**. |
| **UI** | **`dashboard.html`** + **`static/js/dashboard.js`**, **`static/css/styles.css`**. |

---

## 5. HTTP API (Flask)

| Method | Path | Purpose |
|--------|------|---------|
| GET | **`/`** | Dashboard shell |
| GET | **`/api/profiles`** | Subdirectories of `output/` (environment names) |
| GET | **`/api/scan-runs?profile=`** | Dated run folders `YYYYMMDD_scanNN` under that profile |
| GET | **`/api/stats?profile=&run=`** | Aggregates for cards/charts |
| GET | **`/api/vulnerabilities?profile=&run=`** … | Paginated, filterable vulnerability list |
| GET | **`/api/cve/<cve_id>?profile=&run=`** | CVE detail |
| GET | **`/api/export?profile=&run=`** | Excel export (pandas / openpyxl) |

**`run` query parameter:** When dated run folders exist, omitting **`run`** loads the **latest** run’s JSON. **`?run=YYYYMMDD_scanNN`** selects a specific run.

---

## 6. On-disk layout

### Local (no `TRIVY_WORKSPACE`)

```text
trivy_scanner/
├── data/images.json              # Phase 1
├── output/
│   └── <profile>/                # e.g. dev
│       └── <YYYYMMDD_scanNN>/    # one folder per Phase 2 invocation
│           └── <repository>/
│               └── <image>.json  # Trivy JSON
├── scripts/fetch_ecr_images.py
├── scan/scan_images.py
└── app/…
```

### Shared volume (`TRIVY_WORKSPACE=/data` in Compose/K8s)

```text
$TRIVY_WORKSPACE/
├── data/images.json
└── output/<profile>/<YYYYMMDD_scanNN>/<repository>/*.json
```

**Mounting:** scanner **read-write**; dashboard **read-only** on the same PVC/volume.

---

## 7. Environment contract

| Variable | Meaning |
|----------|---------|
| **`TRIVY_WORKSPACE`** | Root for **`data/`** and **`output/`** in containers / shared jobs. |
| **`SCAN_PROFILE`** | Subdirectory under **`output/`**; must match dashboard **`?profile=`**. |
| **`SCAN_RUN_ID`** | Optional fixed run folder name (`YYYYMMDD_scanNN`). |
| **`SCAN_NO_NEW_RUN_FOLDER`** | If `1`, write directly under **`output/<profile>/`** (no dated run subfolder). |
| **`SCAN_MAX_WORKERS`** | Parallel Trivy processes (balance vs Docker stability). |
| **`SCAN_SERIAL_TRIVY`** | If `1`, only one Trivy subprocess at a time (reduces runtime flakes). |
| **`SCAN_RETRIES` / CLI** | Retry policy for transient Trivy failures. |
| **`FETCH_ECR_ALL_TAGS`** | If `1`, Phase 1 uses **`--all-tags`** (legacy inventory). |
| **`FETCH_ECR_SKIP_TAGS`** | Comma-separated tag names to exclude from Phase 1 (in addition to built-in skips such as **`buildcache`** / BuildKit cache manifests). |
| **`SKIP_DOCKER_CHECK`** | In images, skip Docker Desktop probe (scanner containers). |
| **`AWS_REGION` / `AWS_PROFILE`** | Passed through to Phase 1 / ECR login for Phase 2. |

Non-default container sockets: **`DOCKER_HOST`**, **`CONTAINERD_ADDRESS`** (e.g. k3s).

---

## 8. Deployment patterns

| Pattern | Notes |
|---------|--------|
| **Local dev** | **`python -m venv .venv`**, **`pip install -e .`**, use **`.venv/bin/python`** so Flask and deps resolve. |
| **Docker Compose** | **`trivy_scanner/docker-compose.yml`**; build context **repository root**; dashboard + optional **scanner** profile. |
| **Kubernetes** | Example manifests under **`trivy_scanner/deploy/kubernetes/`** and **`deploy/kubernetes/`** (PVC, CronJob scanner, Deployment dashboard, Service). |

Scanner entrypoint: **`trivy_scanner/docker/scanner-entrypoint.sh`** — Phase 1 then Phase 2 with env-driven flags.

---

## 9. Technology stack

| Layer | Choices |
|-------|---------|
| **Language** | Python 3.8+ (see **`pyproject.toml`**) |
| **Web** | Flask, Flask-CORS, Gunicorn (container) |
| **Data / export** | pandas, openpyxl |
| **Frontend** | Server-rendered shell, vanilla JS, Chart.js (CDN) |
| **External CLIs** | AWS CLI, Trivy; Docker (or compatible runtime) for image scans |

---

## 10. Design principles

1. **Stateless web tier** — all authoritative state lives on disk or the volume.
2. **Profiles** are directory names under **`output/`**; no migration layer.
3. **Scan runs** are immutable folders per execution; the UI can compare runs via **`/api/scan-runs`**.
4. **Security** — restrict access to scan JSON in production; prefer IRSA / short-lived AWS credentials for ECR from the scanner, not long-lived keys baked into images.

---

## 11. Related documents

| File | Content |
|------|---------|
| **`README.md`** | Root quick start, two products, Compose one-liners |
| **`docs/STRUCTURE.md`** | Directory tree and conventions |
| **`trivy_scanner/arch.md`** | Same architecture, kept next to the Flask tree |
| **`trivy_scanner/README.md`** | Phase commands, prerequisites, configuration |
| **`trivy_scanner/docker/README.md`** | Dockerfiles, env reference, operational notes |

---

## 12. Mental model (one paragraph)

**AWS ECR** is queried to build a **small, deduplicated `images.json`**. A **scanner job** (or your laptop) runs **Trivy** against each URI, writes **one JSON report per image** under a **dated run folder** inside **`output/<profile>/`**, and the **Flask dashboard** reads those files recursively (latest run by default) to drive **REST APIs** and the **browser UI**. Two repos in this monorepo share only the name “Trivy”; only **`trivy_scanner`** participates in this pipeline end-to-end.
