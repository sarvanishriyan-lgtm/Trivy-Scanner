# Trivy Vulnerability Scanner Dashboard

> **This folder (`trivy_scanner/`)** is the **Flask** dashboard and scan pipeline installed by the **repository root** `pyproject.toml`.  
> A different app lives in **`trivy-automation/`** (FastAPI + Jinja2) — see the root **`README.md`**; do not confuse the two.

A comprehensive web dashboard for visualizing and analyzing Trivy container vulnerability scan results from AWS ECR repositories.

## 📁 Project Structure

Install the app from the **repository root** (the directory that contains `pyproject.toml`), not from inside another project.

```
<repo-root>/
├── pyproject.toml                # pip install -e . (installs trivy_scanner package)
└── trivy_scanner/                # All Flask scanner product files live here
    ├── arch.md                   # Architecture
    ├── docker-compose.yml        # Compose (build context = repo root)
    ├── docker/                   # Dockerfiles + scanner entrypoint
    ├── deploy/kubernetes/        # Example K8s manifests
    ├── app/                      # Flask web application
    │   ├── __init__.py           # Application factory
    │   ├── app.py                # Main application entry point
    │   ├── routes.py             # API routes and handlers
    │   ├── static/               # Static assets
    │   │   ├── css/styles.css
    │   │   └── js/dashboard.js
    │   └── templates/            # HTML templates
    ├── scripts/                  # Phase 1 — ECR image list
    │   └── fetch_ecr_images.py
    ├── scan/                     # Phase 2 — Trivy scanning
    │   └── scan_images.py
    ├── config/                   # Configuration files
    ├── data/                     # Data files
    │   └── images.json           # ECR image metadata
    ├── docs/                     # Documentation
    │   ├── PHASE_1_PLAN.md
    │   ├── PHASE_2_PLAN.md
    │   └── PHASE_3_PLAN.md
    ├── output/                   # Trivy scan results
    ├── tests/                    # Unit tests
    ├── __init__.py               # Package initialization
    ├── run.py                    # Application runner
    ├── MANIFEST.in               # Package manifest
    ├── requirements.txt          # Python dependencies
    └── README.md                 # This file
```

## 🚀 Features

- **ECR Image Discovery**: Automatically fetch all repositories and tagged images from AWS ECR
- **Parallel Vulnerability Scanning**: Multi-threaded Trivy scanning with Docker integration
- **Interactive Web Dashboard**: Modern Flask-based dashboard with real-time filtering
- **Advanced Analytics**: Severity distribution charts, top vulnerable images, and detailed CVE information
- **Pagination & Search**: Handle large datasets with 100-item pagination and multi-field search
- **Export Capabilities**: Download vulnerability reports as Excel spreadsheets
- **Dark Security Theme**: Professional UI designed for security operations

## 📋 Prerequisites

- Python 3.8+
- AWS CLI configured with ECR access
- Docker Desktop (for Trivy scanning)
- Trivy CLI

## 🛠️ Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/sarvanishriyan-lgtm/Trivy-Scanner.git
   cd Trivy-Scanner
   ```

2. **Create a virtual environment in this repository** (do not reuse a venv from another project):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   ```

3. **Install the dashboard package from the repo root:**
   ```bash
   pip install -e .
   ```

4. **Install Trivy CLI:**
   ```bash
   # macOS with Homebrew
   brew install trivy

   # Or download from: https://github.com/aquasecurity/trivy
   ```

5. **Configure AWS CLI:**
   ```bash
   aws configure sso
   # Or use your preferred AWS authentication method
   ```

## 📖 Usage

### Phase 1: Discover ECR Images

The script resolves the AWS profile in this order: **`--profile`** → **`AWS_PROFILE`** / **`AWS_DEFAULT_PROFILE`** → **`trivy_scanner/config/aws_profile`** (one line; copy from **`config/aws_profile.example`**) → implicit **`default`** in `~/.aws/config` if configured.

**Recommended (no export every time):** one-time setup — `cp config/aws_profile.example config/aws_profile`, edit the file so the only non-comment line is your SSO profile name (same as in `aws sso login --profile …`).

1. **SSO login** (when the session expires; profile name must match `config/aws_profile` if you use that file):

   ```bash
   aws sso login --profile YOUR_PROFILE_NAME
   ```

2. **Fetch** (with **`config/aws_profile`** set, no `--profile` or export needed):

   ```bash
   cd trivy_scanner
   python3 scripts/fetch_ecr_images.py --region eu-central-1 --output data/images.json
   ```

   **Default (no extra flags):** one target per repository (**`latest`** tag preferred, else newest **`imagePushedAt`**), then dedupe by **`imageDigest`**. Stderr prints repository count, selected per-repo targets, and unique rows after dedupe.

   **BuildKit `buildcache` tags:** ECR may hold BuildKit cache exports tagged **`buildcache`**; they are not runnable images, so Trivy fails with `unsupported artifact type … buildkit.cacheconfig`. Phase 1 **skips** those manifests and the **`buildcache`** tag by default. Add more excluded tag names with **`--skip-tags foo,bar`** or **`FETCH_ECR_SKIP_TAGS`**.

   ```bash
   python3 scripts/fetch_ecr_images.py --region eu-central-1 --output data/images.json
   ```

   **Legacy — every tag:** add **`--all-tags`** (large **`images.json`**); then Phase 2 can use **`--latest-per-repository`** or **`--per-ecr-image`** if you need to shrink again before scanning.

   Without `config/aws_profile`, pass **`--profile`** or **`export AWS_PROFILE=...`** as before.

3. **Optional — run SSO login from the same command** (interactive; may open a browser):

   ```bash
   python3 scripts/fetch_ecr_images.py --sso-login --profile YOUR_PROFILE_NAME --region eu-central-1 --output data/images.json
   ```

The script checks **`aws sts get-caller-identity`** first so credential problems show up immediately with a clear message.

### Phase 2: Scan Images with Trivy

After Phase 1, `images.json` lists private ECR URIs. Phase 2 runs **`aws ecr get-login-password`** and **`docker login`** once per distinct registry (parsed from each URI) so Trivy can pull images. Use **`--no-ecr-login`** only if every image is already available to Docker (for example public registries only).

```bash
cd trivy_scanner
python3 scan/scan_images.py --max-workers 2
# same AWS profile as Phase 1 (or config/aws_profile / AWS_PROFILE):
python3 scan/scan_images.py --profile YOUR_PROFILE --max-workers 2
# if Docker/containerd/Podman "remote" errors persist: one Trivy at a time + retries (defaults already retry):
python3 scan/scan_images.py --serial-trivy --max-workers 2
# match dashboard profile folder (default dev, or env SCAN_PROFILE):
python3 scan/scan_images.py --scan-profile dev --max-workers 2
# without re-fetching: one scan per repo, or dedupe by digest from a tag-expanded images.json
python3 scan/scan_images.py --latest-per-repository --max-workers 2
python3 scan/scan_images.py --per-ecr-image --max-workers 2
```

`SKIP_DOCKER_CHECK`, `TRIVY_WORKSPACE`, and `SCAN_PROFILE` behave as in **`arch.md`**. Each scan creates **`output/<profile>/<YYYYMMDD_scanNN>/`** (UTC) unless **`SCAN_NO_NEW_RUN_FOLDER=1`** or **`--no-new-run-folder`**. The dashboard **Scan run** control lists these folders and defaults to the latest.

**Why Docker / containerd / Podman / “remote” errors happen:** Trivy pulls and inspects images through the local runtime. Many parallel scans (`--max-workers`) overload the daemon or registry and produce transient failures. Mitigations built into Phase 2: **lower default concurrency**, **automatic retries** when stderr matches common flake patterns, optional **`--serial-trivy`** / **`SCAN_SERIAL_TRIVY=1`**, and tuning **`--scan-retries`** / **`--scan-retry-delay`**. On k3s/RKE2, set **`CONTAINERD_ADDRESS`** (and **`DOCKER_HOST`** if needed) so Trivy hits the right socket.

Docker Compose **scanner**: set **`FETCH_ECR_ALL_TAGS=1`** only if you want Phase 1 legacy one-row-per-tag fetch.

### Phase 3: Launch Dashboard

```bash
# Option 1: From trivy_scanner/ without editable install (adjusts PYTHONPATH)
cd trivy_scanner
python run.py

# Option 2: Using Flask (from repo root, after pip install -e .)
export FLASK_APP=trivy_scanner.app.app
flask run --host=0.0.0.0 --port=5000

# Option 3: Console script (from repo root, after pip install -e .)
trivy-dashboard
```

Then open your browser to: **http://localhost:5000**

## 🔧 Configuration

### Environment Variables

- `FLASK_ENV`: Set to `development` for debug mode
- `AWS_PROFILE`: AWS CLI profile for ECR access
- `AWS_REGION`: AWS region for ECR repositories

### Dashboard Configuration

The dashboard automatically detects Trivy scan results in the `output/` directory. Scan results are organized by environment and repository for easy navigation.

## 📊 Dashboard Features

- **Summary Cards**: Total images scanned, vulnerability counts by severity
- **Interactive Charts**: Severity distribution donut chart, top vulnerable images bar chart
- **Advanced Filtering**: Search by image name, package, or CVE ID; filter by severity
- **Pagination**: 100 items per page with navigation controls
- **CVE Details**: Click any CVE for detailed information and affected images
- **Export**: Download complete vulnerability reports as Excel files

## 🧪 Testing

```bash
# Run unit tests
pytest tests/

# Run with coverage
pytest --cov=trivy_scanner tests/
```

## 📝 Development

### Code Style

```bash
# Format code
black trivy_scanner/

# Lint code
flake8 trivy_scanner/

# Type checking
mypy trivy_scanner/
```

### Adding New Features

1. Create feature branch: `git checkout -b feature/new-feature`
2. Implement changes following the existing code structure
3. Add tests for new functionality
4. Update documentation as needed
5. Submit pull request

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Ensure all tests pass
6. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- [Trivy](https://github.com/aquasecurity/trivy) - Comprehensive vulnerability scanner
- [Flask](https://flask.palletsprojects.com/) - Lightweight WSGI web application framework
- [Chart.js](https://www.chartjs.org/) - Simple yet flexible JavaScript charting library

## 📞 Support

For questions or issues, please open a GitHub issue or contact the maintainers.

```bash
python3 app.py
```

Then navigate to:
```
http://localhost:5000
```

## Dashboard Features

- **Summary Cards**: Images scanned, total vulnerabilities, severity breakdown
- **Charts**: Severity distribution (donut), top images by vulnerabilities (bar)
- **Search & Filter**: By image name, package, CVE ID, and severity level
- **Vulnerability Table**: Sortable table with all CVE details
- **CVE Details Panel**: Click any CVE to see full details, affected images, and references
- **Export**: Download all vulnerabilities as Excel (.xlsx) file
- **Dark Theme**: Security-focused design inspired by modern vulnerability management tools

## Project Structure (this package)

See also the repository-wide layout in **`docs/STRUCTURE.md`** (repo root).

```
trivy_scanner/
├── arch.md
├── docker-compose.yml
├── docker/                     # Dockerfiles + deployment notes
├── deploy/kubernetes/          # Example K8s manifests
├── app/
├── scripts/
├── scan/
├── config/
├── data/
├── output/
├── docs/
├── tests/
├── run.py
├── requirements.txt
└── README.md
```

## Notes

- Phase 1 requires AWS CLI configured.
- Phase 2 requires Trivy CLI installed and Docker running.
- Phase 3 requires Flask and pandas installed (see requirements.txt).
- All phases are independent and can be run separately.

# Trivy-Scanner
# Trivy-Scanner
