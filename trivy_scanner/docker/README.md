# Trivy Dashboard — Docker and deployment notes

Use this file to track Docker-related edits. Add new entries under **Your notes** at the bottom as you change things.

---

## Summary

The project is split into two container images:

- **Scanner:** Phase 1 (`trivy_scanner/scripts/fetch_ecr_images.py`) + Phase 2 (`trivy_scanner/scan/scan_images.py`) — paths relative to repo root
- **Dashboard:** Flask app served with gunicorn (`trivy_scanner.app.app:app`)

Shared JSON data lives under `TRIVY_WORKSPACE` (default `/data`):

- `data/images.json` — from Phase 1
- `output/<profile>/…` — Trivy JSON reports (Phase 2), matches dashboard profile folders

---

## New files added

### `Dockerfile.scanner`

- `python:3.12-slim-bookworm` base
- Installs Trivy (v0.58.2 via official install script), pip deps from `requirements.txt`, `awscli`
- `WORKDIR /app/trivy_scanner`
- `ENTRYPOINT` runs `scanner-entrypoint.sh` (copied to `/entrypoint.sh` in image)

### `Dockerfile.dashboard`

- `python:3.12-slim-bookworm` base
- `WORKDIR /app`; copies repo-root `pyproject.toml` + `trivy_scanner/` → `./trivy_scanner/`, then `pip install . gunicorn`
- `CMD` runs gunicorn bound to `PORT` (default 5000), configurable workers/threads/timeouts

### `scanner-entrypoint.sh`

- Creates `TRIVY_WORKSPACE/data` and `…/output/<SCAN_PROFILE>`
- Phase 1: `python scripts/fetch_ecr_images.py --output $WS/data/images.json` — default one target per repo + digest dedupe; **`FETCH_ECR_ALL_TAGS=1`** → **`--all-tags`**.
- Phase 2: `python scan/scan_images.py --max-workers SCAN_MAX_WORKERS` (passes `AWS_PROFILE` as `--profile`; **`SCAN_LATEST_PER_REPOSITORY=1`** or **`SCAN_PER_ECR_IMAGE=1`** add the matching scan filter)
- Passes `AWS_REGION` / `AWS_PROFILE` to fetch script when set

### `trivy_scanner/docker-compose.yml`

- Service **dashboard:** build context repo root, `trivy_scanner/docker/Dockerfile.dashboard`, port 5000, volume `trivy_workspace:/data:ro`
- Service **scanner** (profile `scan`): same volume read-write, env for AWS / `SCAN_PROFILE`
- Named volume `trivy_workspace` for shared storage

### `.dockerignore`

- Excludes `.git`, `__pycache__`, venvs, local output, etc., to keep images smaller

### `deploy/kubernetes/pvc.yaml`

- PVC `trivy-workspace` (10Gi, ReadWriteMany — needs a storage class that supports RWX)

### `deploy/kubernetes/cronjob-scanner.yaml`

- CronJob `trivy-scanner` — replace image with your registry; tune schedule / resources / AWS

### `deploy/kubernetes/deployment-dashboard.yaml`

- Deployment `trivy-dashboard` — replace image; mounts PVC read-only at `/data`

### `deploy/kubernetes/service-dashboard.yaml`

- Service `trivy-dashboard` — port 80 → 5000

---

## Modified application files

### `trivy_scanner/scan/scan_images.py`

- Paths: reports go under `output/<profile>/<YYYYMMDD_scanNN>/<repository>/` (new run folder each execution, UTC). Flat legacy: `SCAN_NO_NEW_RUN_FOLDER=1` or `--no-new-run-folder`.
- `TRIVY_WORKSPACE`: if set, uses `$TRIVY_WORKSPACE/data/images.json` and `$TRIVY_WORKSPACE/output/<SCAN_PROFILE>/` for scans.
- `SCAN_PROFILE` env (default `dev`) selects the profile subdirectory under `output/`.
- `SCAN_RUN_ID`: optional fixed run folder name (`YYYYMMDD_scanNN`).
- `SKIP_DOCKER_CHECK`: when `1` / `true` / `yes`, skips the Docker Desktop check (required in containers).
- CLI: `--images` / `-i`, `--scan-profile`, `--scan-run-id`, `--no-new-run-folder`, `--profile` / `-p`, `--no-ecr-login`, `--max-workers`, dedupe flags.
- Before scanning, optional **ECR docker login** (default on) for `*.dkr.ecr.*.amazonaws.com` URIs using the same profile resolution as Phase 1 (`--profile`, env, `config/aws_profile`).
- `main()` calls `_resolve_paths()` before scanning.

### `trivy_scanner/app/routes.py`

- If `TRIVY_WORKSPACE` is set, `OUTPUT_DIR` becomes `$TRIVY_WORKSPACE/output` (instead of only the package-relative `output/` folder).
- Loads Trivy JSON from the latest `YYYYMMDD_scanNN` run under each profile when present; **`/api/scan-runs`**, **`?run=`** on stats/vulns/CVE/export.

### `trivy_scanner/run.py`

- `FLASK_DEBUG` from env (`1` / `true` / `yes` = debug on).
- `PORT` from env (default 5000) for the Flask dev server when running `python run.py` directly.

---

## Environment variables (quick reference)

**Scanner / entrypoint:**

| Variable | Role |
|----------|------|
| `TRIVY_WORKSPACE` | Root for `data/` and `output/` (default in script: `/data`) |
| `SCAN_PROFILE` | Profile name for output dir (default `dev`) |
| `SCAN_MAX_WORKERS` | Parallel Trivy jobs (default `2` in script) |
| `SCAN_SERIAL_TRIVY` | `1` → one Trivy at a time (global lock; reduces Docker/containerd errors) |
| `SKIP_DOCKER_CHECK` | Set to `1` in image; skip Docker daemon check |
| `AWS_REGION` | Passed to `fetch_ecr_images.py --region` |
| `AWS_PROFILE` | Passed to `fetch_ecr_images.py --profile` |
| `FETCH_ECR_ALL_TAGS` | `1` → `--all-tags` (legacy full tag list) |
| `FETCH_ECR_SKIP_TAGS` | Comma-separated extra tag names to omit from `images.json` (built-in always skips `buildcache` and BuildKit cache manifests) |

**Dashboard (`Dockerfile` defaults):**

| Variable | Role |
|----------|------|
| `TRIVY_WORKSPACE=/data` | Scan data root |
| `FLASK_DEBUG=false` | Flask debug |
| `PORT` | Gunicorn bind port (default 5000) |
| `GUNICORN_WORKERS`, `GUNICORN_THREADS`, `GUNICORN_TIMEOUT` | Optional tuning |

---

## Build and run (from repository root)

```bash
docker build -f trivy_scanner/docker/Dockerfile.scanner -t your-registry/trivy-scanner:latest .
docker build -f trivy_scanner/docker/Dockerfile.dashboard -t your-registry/trivy-dashboard:latest .

docker compose -f trivy_scanner/docker-compose.yml up -d
docker compose -f trivy_scanner/docker-compose.yml --profile scan run --rm scanner
```

Replace `your-registry/...` in Kubernetes YAML before applying.

---

## Kubernetes

- Apply manifests under `trivy_scanner/deploy/kubernetes/` (e.g. `pvc.yaml`, then `cronjob-scanner.yaml`, `deployment-dashboard.yaml`, `service-dashboard.yaml`).
- Edit image names, schedule, AWS region, resources, and `storageClassName` as needed.
- For EKS, use IRSA / a service account so the scanner can call ECR APIs.
- ReadWriteMany requires a compatible storage class (e.g. EFS); adjust if your cluster is RWO-only.

---

## Your notes (add dated entries below)

_(Example)_ `YYYY-MM-DD` — …
