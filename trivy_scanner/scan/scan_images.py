import argparse
import concurrent.futures
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import defaultdict
from contextlib import nullcontext
from functools import partial
from datetime import datetime, timezone

# Defaults; main() calls _resolve_paths() so Phase 2 matches dashboard layout output/<profile>/...
IMAGES_FILE = 'data/images.json'
OUTPUT_DIR = os.path.join('output', 'dev')
# Per-run root: output/<profile>/<YYYYMMDD_scanNN>/ (set in scan_images before workers start).
RUN_ROOT = os.path.join('output', 'dev')
# Fewer concurrent Trivy runs reduces Docker / containerd / Podman "remote" flake under load.
MAX_WORKERS_DEFAULT = 2
SCAN_TIMEOUT = 600  # 10 minutes per scan

# If stderr contains these (case-insensitive), treat as worth retrying (runtime / registry flake).
_TRIVY_TRANSIENT_MARKERS = (
    'docker',
    'containerd',
    'podman',
    'remote',
    'connection reset',
    'connection refused',
    'broken pipe',
    'i/o timeout',
    'timeout',
    'temporarily unavailable',
    'too many requests',
    '429',
    '502',
    '503',
    '504',
    'gateway time-out',
    'error pulling',
    'failed to pull',
    'transport',
)


def _stderr_looks_transient(stderr: str) -> bool:
    if not stderr:
        return False
    low = stderr.lower()
    return any(m in low for m in _TRIVY_TRANSIENT_MARKERS)

# Scan output folder name: date + scan number, e.g. 20250421_scan01
_SCAN_RUN_ID_RE = re.compile(r'^\d{8}_scan\d+$')

# Private ECR: host is the part before the first '/' in a full image reference.
_ECR_HOST = re.compile(
    r'^(?P<host>(?P<acct>\d{12})\.dkr\.ecr\.(?P<region>[a-z0-9-]+)\.amazonaws\.com)$',
    re.IGNORECASE,
)


def _package_root_dir():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _resolved_aws_profile(cli_profile):
    """Same sources as Phase 1 fetch: --profile, env, then config/aws_profile (one line)."""
    if cli_profile and str(cli_profile).strip():
        return str(cli_profile).strip()
    for key in ('AWS_PROFILE', 'AWS_DEFAULT_PROFILE'):
        v = os.environ.get(key, '').strip()
        if v:
            return v
    path = os.path.join(_package_root_dir(), 'config', 'aws_profile')
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding='utf-8') as f:
            for raw in f:
                line = raw.split('#', 1)[0].strip()
                if line:
                    return line
    except OSError:
        return None
    return None


def ecr_registry_from_image_uri(image_uri):
    """
    Return (registry_host, aws_region) for private ECR image URIs, else None.
    Example: 123456789012.dkr.ecr.eu-central-1.amazonaws.com/my/repo:tag
    """
    if not image_uri or not isinstance(image_uri, str):
        return None
    slash = image_uri.find('/')
    if slash <= 0:
        return None
    host = image_uri[:slash]
    m = _ECR_HOST.match(host)
    if not m:
        return None
    return m.group('host'), m.group('region').lower()


def _unique_ecr_registries(image_entries):
    seen = set()
    out = []
    for entry in image_entries:
        uri = entry.get('image_uri')
        parsed = ecr_registry_from_image_uri(uri)
        if not parsed:
            continue
        if parsed in seen:
            continue
        seen.add(parsed)
        out.append(parsed)
    return out


def ecr_docker_login(registry_host, region, aws_profile=None):
    """
    docker login to a private ECR registry using aws ecr get-login-password.
    Raises RuntimeError on failure.
    """
    env = os.environ.copy()
    env.setdefault('AWS_SDK_LOAD_CONFIG', '1')
    pw_cmd = ['aws']
    if aws_profile:
        pw_cmd += ['--profile', aws_profile]
    pw_cmd += ['ecr', 'get-login-password', '--region', region]
    proc_pw = subprocess.run(pw_cmd, capture_output=True, text=True, timeout=90, env=env)
    if proc_pw.returncode != 0:
        err = (proc_pw.stderr or proc_pw.stdout or '').strip() or 'unknown error'
        raise RuntimeError(f'aws ecr get-login-password failed for {registry_host} ({region}): {err}')
    proc_login = subprocess.run(
        ['docker', 'login', '--username', 'AWS', '--password-stdin', registry_host],
        input=proc_pw.stdout,
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    if proc_login.returncode != 0:
        err = (proc_login.stderr or proc_login.stdout or '').strip() or 'unknown error'
        raise RuntimeError(f'docker login failed for {registry_host}: {err}')


def ensure_ecr_docker_logins(image_entries, aws_profile=None, ecr_login_enabled=True):
    """
    Before Trivy pulls, authenticate Docker to each distinct private ECR registry in the inventory.
    No-op if disabled, no ECR URIs, or no images.
    """
    if not ecr_login_enabled:
        return
    registries = _unique_ecr_registries(image_entries)
    if not registries:
        return
    print(f'ECR docker login for {len(registries)} registry endpoint(s)...')
    for host, region in registries:
        print(f'  logging in to {host} (region {region})')
        ecr_docker_login(host, region, aws_profile=aws_profile)
    print('ECR docker login complete.')


def _resolve_paths(images_override=None, scan_profile_override=None):
    """Align with dashboard: JSON reports live under output/<SCAN_PROFILE>/ when using profiles."""
    global IMAGES_FILE, OUTPUT_DIR, RUN_ROOT
    ws = os.environ.get('TRIVY_WORKSPACE', '').strip()
    if scan_profile_override and str(scan_profile_override).strip():
        profile = str(scan_profile_override).strip()
    else:
        profile = os.environ.get('SCAN_PROFILE', 'dev').strip() or 'dev'
    if images_override:
        IMAGES_FILE = images_override
    elif ws:
        IMAGES_FILE = os.path.join(ws, 'data', 'images.json')
    else:
        IMAGES_FILE = 'data/images.json'
    if ws:
        OUTPUT_DIR = os.path.join(ws, 'output', profile)
    else:
        OUTPUT_DIR = os.path.join('output', profile)
    RUN_ROOT = OUTPUT_DIR


def check_docker_running():
    try:
        result = subprocess.run(
            ['docker', 'info'],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def start_docker():
    if platform.system() == 'Darwin':  # macOS
        print('Docker not running. Starting Docker Desktop...')
        try:
            subprocess.run(['open', '-a', 'Docker'], check=True)
            print('Docker Desktop launched. Waiting for daemon to start...')
            # Wait up to 60 seconds for Docker to be ready
            for i in range(60):
                if check_docker_running():
                    print('Docker daemon is now running.')
                    return True
                time.sleep(1)
            print('Docker daemon did not start within 60 seconds.')
            return False
        except subprocess.CalledProcessError:
            print('Failed to launch Docker Desktop.')
            return False
    else:
        print('Automatic Docker startup not supported on this platform.')
        return False


def ensure_docker_running():
    skip = os.environ.get('SKIP_DOCKER_CHECK', '').lower() in ('1', 'true', 'yes')
    if skip:
        return True
    if not check_docker_running():
        if not start_docker():
            print('Please start Docker manually and try again.')
            return False
    return True


def safe_filename(image_uri):
    sanitized = re.sub(r'[^A-Za-z0-9._-]+', '_', image_uri)
    return sanitized.strip('_')


def _validate_scan_run_id(run_id):
    if not run_id or not isinstance(run_id, str):
        return False
    return bool(_SCAN_RUN_ID_RE.match(run_id.strip()))


def allocate_scan_run_directory(profile_output_dir):
    """
    Create a new sibling directory under profile_output_dir named YYYYMMDD_scanNN
    (NN increments for the same UTC calendar day). Returns the new directory name.
    """
    os.makedirs(profile_output_dir, exist_ok=True)
    date_s = datetime.now(timezone.utc).strftime('%Y%m%d')
    n = 1
    while True:
        rid = f'{date_s}_scan{n:02d}'
        path = os.path.join(profile_output_dir, rid)
        try:
            os.mkdir(path)
            return rid
        except FileExistsError:
            n += 1


def resolve_scan_run_root(profile_output_dir, cli_run_id=None, no_new_run_folder=False):
    """
    Decide RUN_ROOT: either output/<profile> (legacy flat) or output/<profile>/<YYYYMMDD_scanNN>/.
    """
    global RUN_ROOT
    flat = no_new_run_folder or os.environ.get('SCAN_NO_NEW_RUN_FOLDER', '').lower() in ('1', 'true', 'yes')
    if flat:
        RUN_ROOT = profile_output_dir
        return None
    env_rid = os.environ.get('SCAN_RUN_ID', '').strip()
    rid = (cli_run_id or env_rid or '').strip()
    if rid:
        if not _validate_scan_run_id(rid):
            raise ValueError(
                f'Invalid --scan-run-id / SCAN_RUN_ID "{rid}". Expected form YYYYMMDD_scanNN (e.g. 20250421_scan01).',
            )
        run_path = os.path.join(profile_output_dir, rid)
        os.makedirs(run_path, exist_ok=True)
        RUN_ROOT = run_path
        return rid
    new_id = allocate_scan_run_directory(profile_output_dir)
    RUN_ROOT = os.path.join(profile_output_dir, new_id)
    return new_id


def _parse_image_pushed_at(raw):
    if not raw:
        return datetime.min.replace(tzinfo=timezone.utc)
    s = str(raw).replace('Z', '+00:00')
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def filter_per_ecr_image(entries):
    """
    One scan per ECR image manifest: group by image_digest (preferred) or image_uri.
    When image_digest is present, duplicate rows for the same digest collapse to one.
    """
    by_key = defaultdict(list)
    for e in entries:
        if not e.get('image_uri'):
            continue
        key = e.get('image_digest') or e.get('image_uri')
        by_key[key].append(e)
    out = []
    for k in sorted(by_key.keys()):
        group = by_key[k]
        with_ts = [g for g in group if g.get('image_pushed_at')]
        if with_ts:
            out.append(max(with_ts, key=lambda g: _parse_image_pushed_at(g.get('image_pushed_at'))))
        else:
            out.append(sorted(group, key=lambda g: g.get('image_uri', ''))[0])
    return out


def filter_latest_per_repository(entries):
    """
    One scan target per ECR repository: prefer newest image_pushed_at (from Phase 1 fetch);
    if missing, prefer tag 'latest', else lexicographically greatest image_uri (weak tie-break).
    """
    by_repo = defaultdict(list)
    for e in entries:
        if not e.get('image_uri'):
            continue
        repo = e.get('repository') or e.get('repository_name')
        if not repo:
            repo = '_unknown'
        by_repo[repo].append(e)
    out = []
    for repo in sorted(by_repo.keys()):
        group = by_repo[repo]
        with_ts = [g for g in group if g.get('image_pushed_at')]
        if with_ts:
            out.append(max(with_ts, key=lambda g: _parse_image_pushed_at(g.get('image_pushed_at'))))
            continue
        latest_named = [g for g in group if (g.get('tag') or '').lower() == 'latest']
        if latest_named:
            out.append(latest_named[0])
            continue
        out.append(max(group, key=lambda g: g.get('image_uri', '')))
    return out


def load_images():
    """Load Phase 1 inventory; default fetch emits one row per repo (plus digest dedupe), so Phase 2 scans that list as-is."""
    if not os.path.exists(IMAGES_FILE):
        raise FileNotFoundError(f'{IMAGES_FILE} not found. Run Phase 1 first.')

    with open(IMAGES_FILE, 'r') as f:
        images = json.load(f)

    return [entry for entry in images if entry.get('image_uri')]


def scan_image(
    entry,
    scan_retries=3,
    scan_retry_delay_sec=8,
    trivy_lock=None,
):
    image_uri = entry.get('image_uri')
    repository = entry.get('repository', 'unknown')
    repo_dir = os.path.join(RUN_ROOT, repository)
    os.makedirs(repo_dir, exist_ok=True)

    filename = f'{safe_filename(image_uri)}.json'
    output_file = os.path.join(repo_dir, filename)

    print(f'Starting scan for {image_uri}')
    last_stderr = ''
    attempts = max(1, max(0, int(scan_retries)) + 1)
    delay = max(1, int(scan_retry_delay_sec))

    for attempt in range(attempts):
        cache_dir = tempfile.mkdtemp(prefix='trivy_cache_')
        ctx = trivy_lock if trivy_lock is not None else nullcontext()
        try:
            with ctx:
                result = subprocess.run(
                    ['trivy', 'image', '--cache-dir', cache_dir, '--format', 'json', '--output', output_file, image_uri],
                    capture_output=True,
                    text=True,
                    timeout=SCAN_TIMEOUT,
                    env=os.environ.copy(),
                )
        except FileNotFoundError:
            return {'image_uri': image_uri, 'status': 'trivy_not_found', 'error': 'Trivy CLI not found.'}
        except subprocess.TimeoutExpired:
            last_stderr = 'Scan timed out.'
            if attempt + 1 < attempts and _stderr_looks_transient('timeout'):
                print(
                    f'  timeout for {image_uri}, retry {attempt + 2}/{attempts} after {delay}s',
                    flush=True,
                )
                time.sleep(delay)
                delay = min(delay * 2, 120)
                continue
            return {'image_uri': image_uri, 'status': 'timeout', 'error': 'Scan timed out.'}
        finally:
            shutil.rmtree(cache_dir, ignore_errors=True)

        if result.returncode == 0:
            return {'image_uri': image_uri, 'status': 'success', 'output_file': output_file}

        last_stderr = (result.stderr or result.stdout or '').strip() or 'Unknown error'
        if attempt + 1 < attempts and _stderr_looks_transient(last_stderr):
            print(
                f'  transient error for {image_uri}, retry {attempt + 2}/{attempts} after {delay}s: '
                f'{last_stderr[:200]}',
                flush=True,
            )
            time.sleep(delay)
            delay = min(delay * 2, 120)
            continue

        error_payload = {
            'image_uri': image_uri,
            'status': 'failed',
            'error': last_stderr,
        }
        try:
            with open(output_file, 'w') as f:
                json.dump({'scan_error': last_stderr}, f, indent=2)
        except OSError:
            pass

        return error_payload

    err = last_stderr or 'Unknown error'
    try:
        with open(output_file, 'w') as f:
            json.dump({'scan_error': err}, f, indent=2)
    except OSError:
        pass
    return {'image_uri': image_uri, 'status': 'failed', 'error': err}


def _write_scan_run_meta(run_id, scan_profile, image_count):
    if not run_id:
        return
    meta = {
        'run_id': run_id,
        'scan_profile': scan_profile,
        'planned_images': image_count,
        'started_at': datetime.now(timezone.utc).isoformat(),
    }
    try:
        with open(os.path.join(RUN_ROOT, 'scan_run_meta.json'), 'w', encoding='utf-8') as f:
            json.dump(meta, f, indent=2)
    except OSError:
        pass


def scan_images(
    max_workers=MAX_WORKERS_DEFAULT,
    image_entries=None,
    scan_run_id=None,
    no_new_run_folder=False,
    scan_profile_label='dev',
    scan_retries=3,
    scan_retry_delay_sec=8,
    serial_trivy=False,
):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    images = image_entries if image_entries is not None else load_images()

    if not images:
        print(f'No images found in {IMAGES_FILE}.')
        return

    run_id = resolve_scan_run_root(OUTPUT_DIR, cli_run_id=scan_run_id, no_new_run_folder=no_new_run_folder)

    if run_id:
        print(f'Scan run directory: {RUN_ROOT}  (id {run_id})', flush=True)
        _write_scan_run_meta(run_id, scan_profile_label, len(images))
    else:
        print(f'Scan output directory (flat): {RUN_ROOT}', flush=True)

    use_lock = serial_trivy or os.environ.get('SCAN_SERIAL_TRIVY', '').lower() in ('1', 'true', 'yes')
    trivy_lock = threading.Lock() if use_lock else None
    if use_lock:
        print('Serial Trivy: only one scan process uses Docker/containerd at a time (reduces runtime flakes).', flush=True)

    worker = partial(
        scan_image,
        scan_retries=scan_retries,
        scan_retry_delay_sec=scan_retry_delay_sec,
        trivy_lock=trivy_lock,
    )

    print(f'Queued {len(images)} images for scanning with up to {max_workers} concurrent workers.')

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_image = {
            executor.submit(worker, entry): entry.get('image_uri') for entry in images
        }

        for future in concurrent.futures.as_completed(future_to_image):
            image_uri = future_to_image[future]
            try:
                result = future.result()
                results.append(result)
                status = result.get('status')
                if status == 'success':
                    print(f'Completed scan for {image_uri}')
                else:
                    print(f'Failed scan for {image_uri}: {result.get("error")}')
            except Exception as exc:
                print(f'Unhandled exception scanning {image_uri}: {exc}')

    success_count = sum(1 for r in results if r.get('status') == 'success')
    failure_count = len(results) - success_count
    print(f'Scanning complete: {success_count} succeeded, {failure_count} failed.')
    print(f'Trivy JSON reports: {RUN_ROOT}')


def parse_args():
    parser = argparse.ArgumentParser(
        description='Scan container images from images.json with Trivy (Phase 2). '
        'Retries transient Docker/containerd/Podman/registry errors by default. '
        'Private ECR: docker login is automatic unless --no-ecr-login.',
    )
    parser.add_argument('--images', '-i', help='Path to images.json (default: data/images.json or $TRIVY_WORKSPACE/data/images.json)')
    parser.add_argument('--max-workers', '-w', type=int, default=MAX_WORKERS_DEFAULT,
                        help='Maximum number of concurrent scans (lower if Docker/containerd errors under load)')
    parser.add_argument(
        '--scan-retries',
        type=int,
        default=3,
        metavar='N',
        help='Extra Trivy attempts after the first failure when stderr looks like Docker/containerd/registry flake (default 3).',
    )
    parser.add_argument(
        '--scan-retry-delay',
        type=int,
        default=8,
        metavar='SEC',
        help='Initial seconds to wait before a retry; doubles each retry up to 120s (default 8).',
    )
    parser.add_argument(
        '--serial-trivy',
        action='store_true',
        help='Global lock so only one Trivy subprocess runs at a time (strongest fix for Docker/containerd contention).',
    )
    parser.add_argument(
        '--scan-profile',
        help='Output subdirectory under output/ (default: env SCAN_PROFILE or "dev"). Must match dashboard ?profile=.',
    )
    parser.add_argument('--profile', '-p', help='AWS CLI profile for ECR get-login-password (same as Phase 1)')
    parser.add_argument(
        '--no-ecr-login',
        action='store_true',
        help='Skip aws ecr get-login-password / docker login (e.g. only public images)',
    )
    scan_scope = parser.add_mutually_exclusive_group()
    scan_scope.add_argument(
        '--latest-per-repository',
        action='store_true',
        help='One scan per ECR repository (newest image_pushed_at, else tag latest / one URI).',
    )
    scan_scope.add_argument(
        '--per-ecr-image',
        action='store_true',
        dest='per_ecr_image',
        help='One scan per ECR image manifest: dedupe by image_digest (or by image_uri if digest missing).',
    )
    parser.add_argument(
        '--scan-run-id',
        metavar='ID',
        help='Fixed subdirectory under output/<profile>/ (YYYYMMDD_scanNN). Default: create a new dated run folder.',
    )
    parser.add_argument(
        '--no-new-run-folder',
        action='store_true',
        help='Write JSON reports directly under output/<profile>/ (no YYYYMMDD_scanNN subfolder).',
    )
    return parser.parse_args()


def main():
    args = parse_args()
    _resolve_paths(images_override=args.images, scan_profile_override=args.scan_profile)
    profile_label = os.path.basename(os.path.normpath(OUTPUT_DIR))
    try:
        if not ensure_docker_running():
            return 1
        images = load_images()
        if args.latest_per_repository:
            n_before = len(images)
            images = filter_latest_per_repository(images)
            print(f'Latest per repository: reduced {n_before} inventory row(s) to {len(images)} scan target(s).')
        elif args.per_ecr_image:
            n_before = len(images)
            images = filter_per_ecr_image(images)
            print(f'Per ECR image (per digest): reduced {n_before} inventory row(s) to {len(images)} scan target(s).')
        aws_prof = _resolved_aws_profile(args.profile)
        ensure_ecr_docker_logins(images, aws_profile=aws_prof, ecr_login_enabled=not args.no_ecr_login)
        try:
            scan_images(
                max_workers=args.max_workers,
                image_entries=images,
                scan_run_id=args.scan_run_id,
                no_new_run_folder=args.no_new_run_folder,
                scan_profile_label=profile_label,
                scan_retries=args.scan_retries,
                scan_retry_delay_sec=args.scan_retry_delay,
                serial_trivy=args.serial_trivy,
            )
        except ValueError as exc:
            print(f'Error: {exc}')
            return 1
    except (RuntimeError, FileNotFoundError) as exc:
        print(f'Error: {exc}')
        return 1

    return 0


if __name__ == '__main__':
    raise SystemExit(main())