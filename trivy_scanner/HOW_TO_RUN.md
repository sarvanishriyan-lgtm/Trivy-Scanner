# How to run the Trivy dashboard

This guide walks through a full run: **AWS login → discover ECR images → scan with Trivy → open the dashboard → (optional) generate an Excel report**.

There is **no database**. Scan results live as **Trivy JSON files** under `output/`. The dashboard and `generate_report.py` only **read** those files — they do not run new scans.

---

## What you need

| Tool | Used for |
|------|----------|
| Python 3.8+ | All phases |
| AWS CLI + ECR access | Phase 1 and Phase 2 (ECR login) |
| [Trivy](https://github.com/aquasecurity/trivy) | Phase 2 |
| Docker Desktop | Phase 2 (Trivy pulls images through Docker) |
| openpyxl | Excel report (`scripts/generate_report.py`; included via `pip install -e .`) |

---

## Where to run commands

The repo has two important folders:

```text
Trivy_dashboard/          ← repository root (contains pyproject.toml)
└── trivy_scanner/        ← run Phase 1, 2, and python run.py from here
```

Check your terminal prompt:

| Prompt ends with | You are in | What to do |
|------------------|------------|------------|
| `Trivy_dashboard %` | Repo root | `cd trivy_scanner` before Phase 1–3 |
| `trivy_scanner %` | Scanner folder | **Do not** run `cd trivy_scanner` again |

**Common mistakes**

- `cd Trivy_dashboard` while already inside the repo → fails (you are already there).
- `cd trivy_scanner` while already in `trivy_scanner` → fails (no nested folder).
- `pip install -e` without `.` → fails; use **`pip install -e .`** from the repo root.

---

## Step 0 — One-time install

Run once from the **repository root** (`Trivy_dashboard`, where `pyproject.toml` lives):

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .                   # note the dot — installs this repo
brew install trivy                 # or install from https://github.com/aquasecurity/trivy
```

---

## Step 1 — AWS SSO login and profile

Phase 1 and Phase 2 both need valid AWS credentials for your ECR account. With **IAM Identity Center (SSO)**, log in before each session (or when credentials expire).

### 1a. Find your profile name

```bash
aws configure list-profiles
```

Example output: `unosecur-prod`. Use that name below as `YOUR_PROFILE`.

### 1b. Log in with SSO

```bash
aws sso login --profile YOUR_PROFILE
```

A browser window may open; complete sign-in, then return to the terminal.

### 1c. Confirm credentials work

```bash
aws sts get-caller-identity --profile YOUR_PROFILE
```

You should see an `Account`, `UserId`, and `Arn`. If this fails, fix AWS access before continuing.

### 1d. Save the profile for this project (recommended)

So you do not pass `--profile` on every command:

```bash
cd trivy_scanner
cp config/aws_profile.example config/aws_profile
```

Edit `config/aws_profile`: **one non-comment line** = your profile name (e.g. `unosecur-prod`).

**Alternative:** set it in the shell for the session:

```bash
export AWS_PROFILE=YOUR_PROFILE
```

### Important: use the same profile in Phase 1 and Phase 2

| Phase | How it picks a profile |
|-------|-------------------------|
| **Phase 1** (`fetch_ecr_images.py`) | `--profile`, `AWS_PROFILE`, `config/aws_profile`, or auto-probe (first profile that passes `sts get-caller-identity`) |
| **Phase 2** (`scan_images.py`) | `--profile`, `AWS_PROFILE`, or `config/aws_profile` only — **no auto-probe** |

If Phase 1 works but Phase 2 fails with `Unable to locate credentials` on `aws ecr get-login-password`, Phase 2 did not get a profile. Fix with **`config/aws_profile`**, **`export AWS_PROFILE=...`**, or **`--profile YOUR_PROFILE`** on the scan command.

**When SSO expires:** run `aws sso login --profile YOUR_PROFILE` again, then retry.

---

## Step 2 — Go to `trivy_scanner`

```bash
cd /path/to/Trivy_dashboard/trivy_scanner
source ../.venv/bin/activate
```

Skip `cd trivy_scanner` if your prompt already shows `trivy_scanner`.

---

## Step 3 — (Optional) Start fresh

Only if you want to **delete old inventory and scan results** before a new run.

```bash
# Still in trivy_scanner/
rm -f data/images.json
rm -rf output/
mkdir -p data output
```

| Remove | Effect |
|--------|--------|
| `data/images.json` | Phase 1 inventory gone — run Phase 1 again |
| `output/` | All Trivy reports gone — run Phase 2 again |

To **re-scan only** (keep `images.json`): `rm -rf output/` then run Step 5.

---

## Step 4 — Phase 1: Discover ECR images

Creates `data/images.json` (one image per repository by default).

```bash
aws sso login --profile YOUR_PROFILE    # if session may be expired

python3 scripts/fetch_ecr_images.py \
  --region eu-central-1 \
  --output data/images.json \
  --profile YOUR_PROFILE
```

If `config/aws_profile` is set, you can omit `--profile`:

```bash
python3 scripts/fetch_ecr_images.py --region eu-central-1 --output data/images.json
```

**Check it worked:**

```bash
ls -l data/images.json
```

You should see a non-empty file. If Phase 2 says `data/images.json not found`, you are in the wrong directory or Step 3 deleted the file without re-running Step 4.

**Optional:** SSO from the script (interactive):

```bash
python3 scripts/fetch_ecr_images.py --sso-login --profile YOUR_PROFILE --region eu-central-1 --output data/images.json
```

---

## Step 5 — Phase 2: Scan with Trivy

Requires: `data/images.json`, Docker running, AWS profile (see Step 1).

```bash
aws sso login --profile YOUR_PROFILE    # if needed

python3 scan/scan_images.py \
  --profile YOUR_PROFILE \
  --max-workers 2
```

With `config/aws_profile` or `export AWS_PROFILE=YOUR_PROFILE`:

```bash
python3 scan/scan_images.py --max-workers 2
```

If Docker is flaky under load:

```bash
python3 scan/scan_images.py --profile YOUR_PROFILE --serial-trivy --max-workers 2
```

Results go under `output/<profile>/<YYYYMMDD_scanNN>/` (default profile folder name: `dev`).

---

## Step 6 — Phase 3: Start the dashboard

From **`trivy_scanner/`**:

```bash
python run.py
```

Or from the **repo root** (after `pip install -e .`):

```bash
trivy-dashboard
```

Open **http://localhost:5000**.

In the UI, choose the **profile** (e.g. `dev`) and **scan run** that match the folder under `output/`.

Stop the server with `Ctrl+C`.

**Export in the browser:** The **Export Report** button also builds an `.xlsx` from the same JSON on disk. For large scans (tens of thousands of rows), prefer **Step 7** below — it runs outside the web server and avoids memory pressure on the dashboard.

---

## Step 7 — Excel report (standalone script)

Use **`scripts/generate_report.py`** after Phase 2 finishes. It reads **existing** Trivy JSON under `output/` — **no new scan**, no dashboard required.

### What it does

| Behavior | Detail |
|----------|--------|
| Data source | `output/<profile>/[<run>/]<repository>/*.json` (or `$TRIVY_WORKSPACE/output/...`) |
| One sheet per image | Grouped by ECR image (`ArtifactName`, or repository folder as fallback) |
| Sheet names | Core repo name only (registry/tag stripped), illegal Excel chars removed, max **30** characters |
| Columns (in order) | `library_package`, `vulnerability`, `installed_version`, `fixed_version`, `severity`, `description` |
| Sorting | CRITICAL and HIGH rows first on each sheet |
| Formatting | Auto column widths (`description` capped at width 50) |

### Commands (from `trivy_scanner/`)

```bash
# Latest scan run for profile dev → vulnerability_report_dev_<run>.xlsx
python3 scripts/generate_report.py --profile dev

# Specific scan run + custom output file
python3 scripts/generate_report.py --profile dev --run 20250601_scan01 -o reports/my_report.xlsx

# List available run folders
python3 scripts/generate_report.py --profile dev --list-runs

# Read JSON from a specific directory tree
python3 scripts/generate_report.py --input-dir output/dev/20250601_scan01 -o report.xlsx
```

**Requires:** `openpyxl` (installed with `pip install -e .` from repo root). If missing: `pip install openpyxl`.

**You do not need to rescan** to regenerate the Excel file — only re-run this script after changing options or after a new Phase 2 run.

---

## End-to-end checklist

Use this for a full run from scratch:

- [ ] **0** — `pip install -e .` from repo root (once)
- [ ] **1** — `aws sso login --profile YOUR_PROFILE` and `aws sts get-caller-identity --profile YOUR_PROFILE`
- [ ] **1d** — `config/aws_profile` or `export AWS_PROFILE=YOUR_PROFILE`
- [ ] **2** — `cd trivy_scanner` and activate venv
- [ ] **3** — (optional) clear `data/images.json` and `output/`
- [ ] **4** — Phase 1 → `data/images.json` exists
- [ ] **5** — Phase 2 with **same profile** as Phase 1 → JSON under `output/`
- [ ] **6** — (optional) `python run.py` → http://localhost:5000
- [ ] **7** — (optional) `python3 scripts/generate_report.py --profile dev` → `.xlsx` on disk

---

## Quick reference

| Step | Command (from `trivy_scanner/`) |
|------|----------------------------------|
| SSO login | `aws sso login --profile YOUR_PROFILE` |
| Verify AWS | `aws sts get-caller-identity --profile YOUR_PROFILE` |
| Clear data | `rm -f data/images.json && rm -rf output/` |
| Phase 1 | `python3 scripts/fetch_ecr_images.py --region eu-central-1 --output data/images.json --profile YOUR_PROFILE` |
| Phase 2 | `python3 scan/scan_images.py --profile YOUR_PROFILE --max-workers 2` |
| Phase 3 (UI) | `python run.py` |
| Excel report | `python3 scripts/generate_report.py --profile dev` |
| UI | http://localhost:5000 |

---

## Docker Compose (optional)

From **repository root**:

```bash
docker compose -f trivy_scanner/docker-compose.yml up -d
docker compose -f trivy_scanner/docker-compose.yml --profile scan run --rm scanner
```

Set `AWS_PROFILE` and `AWS_REGION` in the environment or compose file for the scanner service.

**Clear Docker data and start over:**

```bash
docker compose -f trivy_scanner/docker-compose.yml down -v
docker compose -f trivy_scanner/docker-compose.yml up -d
docker compose -f trivy_scanner/docker-compose.yml --profile scan run --rm scanner
```

See `docker/README.md` for build and env details.

---

## Kubernetes (optional)

Apply manifests under `deploy/kubernetes/` (PVC → CronJob → Deployment + Service). Both workloads use `TRIVY_WORKSPACE=/data` on a shared volume.

---

## Data layout on disk

```text
trivy_scanner/
├── data/images.json              # Phase 1
├── scripts/generate_report.py    # Step 7 — multi-sheet Excel from output/
├── output/
│   └── <profile>/                # e.g. dev
│       └── 20250601_scan01/      # one folder per scan run
│           └── <repository>/
│               └── *.json        # Phase 2 (Trivy) — read by dashboard & generate_report.py
└── vulnerability_report_<profile>_<run>.xlsx   # default output of generate_report.py
```

---

## Troubleshooting

| Problem | What to do |
|---------|------------|
| `cd: no such file or directory: trivy_scanner` | You are already in `trivy_scanner` — skip that `cd` |
| `pip install -e` / “requires 1 argument” | Use `pip install -e .` from repo root |
| `data/images.json not found` | Run Step 4 from `trivy_scanner/`; confirm with `ls data/images.json` |
| Phase 1 OK, Phase 2 `NoCredentials` on `get-login-password` | Use `--profile YOUR_PROFILE` on Phase 2, or set `config/aws_profile` / `AWS_PROFILE` (Step 1d) |
| `Unable to locate credentials` | `aws sso login --profile YOUR_PROFILE`, then verify with `aws sts get-caller-identity` |
| SSO / token expired | `aws sso login --profile YOUR_PROFILE` and retry |
| Docker not running | Start Docker Desktop; Phase 2 will try to launch it on macOS |
| Trivy / Docker errors under load | `--serial-trivy` and lower `--max-workers` |
| Empty or stale dashboard | Check `output/<profile>/`; clear data (Step 3) and re-run Steps 4–6 |
| Excel export slow / browser hangs | Use `python3 scripts/generate_report.py` (Step 7) instead of dashboard Export |
| `generate_report.py`: no data / dir not found | Run Phase 2 first; check `--profile` and `--run`; use `--list-runs` |
| `generate_report.py`: ModuleNotFoundError openpyxl | `pip install openpyxl` or `pip install -e .` from repo root |
| `buildcache` scan failures | Re-run Phase 1 (skips `buildcache` tags by default) |

More detail: `arch.md`, `README.md`, `docker/README.md`.
