import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

DEFAULT_IMAGES_FILE = 'data/images.json'

# Tags / manifests that are not runnable OCI images (Trivy cannot scan BuildKit cache exports).
_DEFAULT_INVENTORY_SKIP_TAGS_LOWER = frozenset({'buildcache'})

# First successful auto-detected profile (from CLI probe); avoids probing on every ECR call.
_cached_working_profile = None
_probe_ran = False


def _reset_working_profile_probe():
    """Clear memoized STS probe so resolution can run again (e.g. after `aws sso login`)."""
    global _cached_working_profile, _probe_ran
    _cached_working_profile = None
    _probe_ran = False


def _package_root_dir():
    """Directory containing app/, scripts/, config/ (trivy_scanner package root)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _profile_from_project_config():
    """
    One-line file: trivy_scanner/config/aws_profile (gitignored).
    First non-empty, non-comment line is the AWS CLI profile name (e.g. your SSO profile).
    """
    path = os.path.join(_package_root_dir(), 'config', 'aws_profile')
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding='utf-8') as f:
            for raw in f:
                line = raw.split('#', 1)[0].strip()
                if not line:
                    continue
                return line
    except OSError:
        return None
    return None


_AUTH_KEY_LINE = re.compile(
    r'(?m)^\s*(sso_session|sso_start_url|sso_role_name|role_arn|credential_process|'
    r'web_identity_token_file|source_profile|aws_access_key_id|login_session)\s*=',
)


def _read_aws_config():
    path = os.path.expanduser('~/.aws/config')
    if not os.path.isfile(path):
        return ''
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return ''


def _iter_config_profile_blocks(content):
    """Yield (cli_profile_name, section_body) for [default] and [profile …]."""
    if not content:
        return
    for m in re.finditer(r'(?ms)^\[(profile [^\]]+|default)\]\s*$(.*?)(?=^\[|\Z)', content):
        header = m.group(1).strip()
        block = m.group(2)
        if header == 'default':
            yield 'default', block
        elif header.startswith('profile '):
            yield header[len('profile ') :].strip(), block


def _block_is_identity_center(block):
    """IAM Identity Center / legacy SSO on a profile section."""
    if re.search(r'(?m)^\s*sso_session\s*=', block):
        return True
    if re.search(r'(?m)^\s*sso_start_url\s*=', block) and re.search(r'(?m)^\s*sso_account_id\s*=', block):
        return True
    return False


def _sole_profile_with_login_session(content):
    """Exactly one profile has `login_session` (from `aws login`)."""
    if not content:
        return None
    names = []
    for pname, block in _iter_config_profile_blocks(content):
        if re.search(r'(?m)^\s*login_session\s*=', block):
            names.append(pname)
    return names[0] if len(names) == 1 else None


def _sole_identity_center_profile(content):
    """Exactly one profile looks like IAM Identity Center / SSO."""
    if not content:
        return None
    names = []
    for pname, block in _iter_config_profile_blocks(content):
        if _block_is_identity_center(block):
            names.append(pname)
    return names[0] if len(names) == 1 else None


def _implicit_default_profile(content=None):
    """[default] or [profile default] with any recognized auth keys."""
    content = content if content is not None else _read_aws_config()
    if not content:
        return None
    for header in (r'^\[default\]\s*$', r'^\[profile default\]\s*$'):
        m = re.search(rf'(?ms){header}(.*?)(?=^\[|\Z)', content)
        if not m:
            continue
        if _AUTH_KEY_LINE.search(m.group(1)):
            return 'default'
    return None


def _aws_configure_list_profiles():
    env = os.environ.copy()
    env.setdefault('AWS_SDK_LOAD_CONFIG', '1')
    proc = subprocess.run(
        ['aws', 'configure', 'list-profiles'],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _probe_first_working_profile(region=None):
    """
    After `aws sso login`, credentials are tied to a profile name. If resolution failed,
    try each profile from `aws configure list-profiles` until sts get-caller-identity succeeds.
    Result is memoized for this process (many ECR calls).
    """
    global _cached_working_profile, _probe_ran
    if _probe_ran:
        return _cached_working_profile
    _probe_ran = True
    env = os.environ.copy()
    env.setdefault('AWS_SDK_LOAD_CONFIG', '1')
    for p in _aws_configure_list_profiles()[:50]:
        cmd = ['aws', '--profile', p, 'sts', 'get-caller-identity', '--output', 'json']
        if region:
            cmd = ['aws', '--profile', p, '--region', region, 'sts', 'get-caller-identity', '--output', 'json']
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25, env=env)
        if proc.returncode == 0:
            _cached_working_profile = p
            return p
    _cached_working_profile = None
    return None


def resolved_aws_profile(cli_profile, region=None):
    """
    Profile for AWS CLI calls: explicit args/env/file, then config heuristics, then
    probe list-profiles until sts succeeds (supports SSO after `aws sso login --profile X`
    when X is not the only named profile in config).
    """
    if cli_profile and str(cli_profile).strip():
        return str(cli_profile).strip()
    for key in ('AWS_PROFILE', 'AWS_DEFAULT_PROFILE'):
        v = os.environ.get(key, '').strip()
        if v:
            return v
    cfg = _profile_from_project_config()
    if cfg:
        return cfg

    content = _read_aws_config()
    listed = _aws_configure_list_profiles()
    if len(listed) == 1:
        return listed[0]

    sole_icc = _sole_identity_center_profile(content)
    if sole_icc:
        return sole_icc

    sole_login = _sole_profile_with_login_session(content)
    if sole_login:
        return sole_login

    implicit = _implicit_default_profile(content)
    if implicit:
        return implicit

    return _probe_first_working_profile(region)


def run_aws_command(args, profile=None, region=None):
    command = ['aws']
    rp = resolved_aws_profile(profile, region)
    if rp:
        command += ['--profile', rp]
    if region:
        command += ['--region', region]
    command += args + ['--output', 'json']

    env = os.environ.copy()
    # Ensures shared config file (~/.aws/config) is honored for SSO-based profiles.
    env.setdefault('AWS_SDK_LOAD_CONFIG', '1')

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        return json.loads(result.stdout)
    except FileNotFoundError:
        raise RuntimeError('AWS CLI not found. Install and configure AWS CLI before running this script.')
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else 'No error output.'
        msg = f"AWS CLI command failed: {' '.join(command)}\n{stderr}"
        if 'NoCredentials' in stderr or 'Unable to locate credentials' in stderr:
            msg += (
                "\n\nNo credentials. Run **aws sso login --profile YOUR_PROFILE** (or **aws login**) for the account "
                "that can read ECR, then retry. Optional: put YOUR_PROFILE in **trivy_scanner/config/aws_profile** "
                "or pass **--profile** / **export AWS_PROFILE**."
            )
        elif 'sso' in stderr.lower() and ('expired' in stderr.lower() or 'invalid_grant' in stderr.lower() or 'reauthenticate' in stderr.lower()):
            msg += (
                "\n\nSSO session may be expired. Run:"
                f"\n  aws sso login --profile {rp or 'YOUR_PROFILE'}"
            )
        elif 'TokenRetrievalError' in stderr or 'refresh failed' in stderr.lower():
            msg += (
                "\n\nCredential refresh failed. Try:"
                f"\n  aws sso login --profile {rp or 'YOUR_PROFILE'}"
            )
        raise RuntimeError(msg)


def ensure_aws_identity(profile, region):
    """Fail fast with a clear message if AWS CLI cannot authenticate."""
    try:
        run_aws_command(['sts', 'get-caller-identity'], profile=profile, region=region)
    except RuntimeError:
        raise


def run_sso_login(profile):
    """Run `aws sso login` (may open a browser). With a profile name, uses --profile; otherwise CLI default."""
    env = os.environ.copy()
    env.setdefault('AWS_SDK_LOAD_CONFIG', '1')
    if profile:
        cmd = ['aws', '--profile', profile, 'sso', 'login']
    else:
        cmd = ['aws', 'sso', 'login']
    print(f'Running: {" ".join(cmd)}', file=sys.stderr)
    proc = subprocess.run(cmd, env=env)
    return proc.returncode == 0


def list_ecr_repositories(profile=None, region=None):
    repositories = []
    next_token = None

    while True:
        args = ['ecr', 'describe-repositories']
        if next_token:
            args += ['--next-token', next_token]

        data = run_aws_command(args, profile=profile, region=region)
        repositories.extend(data.get('repositories', []))
        next_token = data.get('nextToken')
        if not next_token:
            break

    return repositories


def _pushed_at_sort_key(detail):
    """ECR imageDetail sort key: newest push wins."""
    raw = detail.get('imagePushedAt') if isinstance(detail, dict) else None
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


def _pick_primary_tag(tags):
    """One tag to represent a digest: prefer `latest`, else stable tie-break."""
    if not tags:
        return None
    by_lower = {t.lower(): t for t in tags}
    if 'latest' in by_lower:
        return by_lower['latest']
    return sorted(tags)[-1]


def _merged_skip_tags_lower(extra_from_cli=None):
    """Lowercase tag names excluded from inventory (default + FETCH_ECR_SKIP_TAGS + --skip-tags)."""
    names = set(_DEFAULT_INVENTORY_SKIP_TAGS_LOWER)
    raw = os.environ.get('FETCH_ECR_SKIP_TAGS', '').strip()
    if raw:
        names.update(x.strip().lower() for x in raw.split(',') if x.strip())
    if extra_from_cli:
        for x in extra_from_cli:
            if x and str(x).strip():
                names.add(str(x).strip().lower())
    return frozenset(names)


def _is_buildkit_cache_manifest(detail):
    """ECR may store BuildKit cache blobs; Trivy reports unsupported artifact type for these."""
    if not isinstance(detail, dict):
        return False
    for key in ('artifactMediaType', 'imageManifestMediaType'):
        val = (detail.get(key) or '').lower()
        if 'buildkit.cacheconfig' in val:
            return True
    return False


def _detail_eligible_for_inventory(detail, skip_tags_lower):
    if _is_buildkit_cache_manifest(detail):
        return False
    tags = detail.get('imageTags') or []
    if not tags:
        return False
    return any(str(t).lower() not in skip_tags_lower for t in tags)


def _pick_display_tag(tags, skip_tags_lower):
    """Like _pick_primary_tag but ignores skipped tag names (e.g. buildcache)."""
    if not tags:
        return None
    by_lower = {str(t).lower(): t for t in tags}
    if 'latest' in by_lower and 'latest' not in skip_tags_lower:
        return by_lower['latest']
    candidates = [t for t in tags if str(t).lower() not in skip_tags_lower]
    if not candidates:
        return None
    return sorted(candidates)[-1]


def _select_one_detail_per_repository(image_details, skip_tags_lower):
    """
    One manifest per repository: prefer any image tagged 'latest' (newest push among those);
    otherwise the detail with the newest imagePushedAt.
    Skips BuildKit cache manifests and tags in skip_tags_lower so :buildcache does not win as "newest".
    """
    filtered = [d for d in image_details if _detail_eligible_for_inventory(d, skip_tags_lower)]
    if not filtered:
        return None
    with_latest = []
    for d in filtered:
        tags = d.get('imageTags') or []
        if any(str(t).lower() == 'latest' for t in tags):
            with_latest.append(d)
    if with_latest:
        return max(with_latest, key=_pushed_at_sort_key)
    return max(filtered, key=_pushed_at_sort_key)


def _inventory_row_from_detail(
    repository_name,
    repository_uri,
    created_at,
    tag_immutability,
    encryption_type,
    detail,
    skip_tags_lower,
):
    tags = detail.get('imageTags') or []
    tag = _pick_display_tag(tags, skip_tags_lower)
    if not tag:
        return None
    pushed = detail.get('imagePushedAt')
    digest = detail.get('imageDigest')
    return {
        'repository': repository_name,
        'repository_name': repository_name,
        'repository_uri': repository_uri,
        'created_at': created_at,
        'tag_immutability': tag_immutability,
        'encryption_type': encryption_type,
        'tag': tag,
        'image_uri': f'{repository_uri}:{tag}',
        'image_pushed_at': pushed,
        'image_digest': digest,
    }


def _row_pushed_at_sort_key(row):
    return _pushed_at_sort_key({'imagePushedAt': row.get('image_pushed_at')})


def _dedupe_rows_by_image_digest(rows):
    """Keep one row per imageDigest (fallback key: image_uri if digest missing)."""
    best = {}
    for row in rows:
        d = row.get('image_digest')
        key = d if d else row.get('image_uri') or id(row)
        prev = best.get(key)
        if prev is None or _row_pushed_at_sort_key(row) > _row_pushed_at_sort_key(prev):
            best[key] = row
    out = list(best.values())
    out.sort(key=lambda r: (r.get('repository') or '', r.get('image_uri') or ''))
    return out


def list_repository_images(repository_name, profile=None, region=None):
    images = []
    next_token = None

    while True:
        args = [
            'ecr',
            'describe-images',
            '--repository-name',
            repository_name,
            '--filter',
            'tagStatus=TAGGED',
        ]
        if next_token:
            args += ['--next-token', next_token]

        data = run_aws_command(args, profile=profile, region=region)
        images.extend(data.get('imageDetails', []))
        next_token = data.get('nextToken')
        if not next_token:
            break

    return images


def _append_image_row(
    image_entries,
    repository_name,
    repository_uri,
    created_at,
    tag_immutability,
    encryption_type,
    image,
    tag,
):
    pushed = image.get('imagePushedAt')
    digest = image.get('imageDigest')
    image_entries.append({
        'repository': repository_name,
        'repository_name': repository_name,
        'repository_uri': repository_uri,
        'created_at': created_at,
        'tag_immutability': tag_immutability,
        'encryption_type': encryption_type,
        'tag': tag,
        'image_uri': f'{repository_uri}:{tag}',
        'image_pushed_at': pushed,
        'image_digest': digest,
    })


def collect_images(profile=None, region=None, all_tags=False, extra_skip_tags=None):
    """
    Default: one scan target per repository (prefer `latest`, else newest imagePushedAt), then
    dedupe by imageDigest. Optional --all-tags: legacy one row per tag.
    Skips BuildKit cache manifests and default tag `buildcache` (override via FETCH_ECR_SKIP_TAGS / --skip-tags).
    """
    skip_tags_lower = _merged_skip_tags_lower(extra_from_cli=extra_skip_tags)
    repositories = list_ecr_repositories(profile=profile, region=region)
    repos_valid = [r for r in repositories if r.get('repositoryName') and r.get('repositoryUri')]
    repositories_found = len(repos_valid)

    image_entries = []

    if all_tags:
        for repository in repos_valid:
            repository_name = repository.get('repositoryName')
            repository_uri = repository.get('repositoryUri')
            created_at = repository.get('createdAt')
            tag_immutability = repository.get('imageTagMutability')
            encryption_type = repository.get('encryptionConfiguration', {}).get('encryptionType')
            image_details = list_repository_images(repository_name, profile=profile, region=region)
            for image in image_details:
                if not _detail_eligible_for_inventory(image, skip_tags_lower):
                    continue
                tags = image.get('imageTags') or []
                for tag in tags:
                    if str(tag).lower() in skip_tags_lower:
                        continue
                    _append_image_row(
                        image_entries,
                        repository_name,
                        repository_uri,
                        created_at,
                        tag_immutability,
                        encryption_type,
                        image,
                        tag,
                    )
        print(
            f'Fetch mode --all-tags: repositories_found={repositories_found}, '
            f'rows_written={len(image_entries)} (no per-repo / digest filter).',
            file=sys.stderr,
        )
        return image_entries

    per_repo_rows = []
    for repository in repos_valid:
        repository_name = repository.get('repositoryName')
        repository_uri = repository.get('repositoryUri')
        created_at = repository.get('createdAt')
        tag_immutability = repository.get('imageTagMutability')
        encryption_type = repository.get('encryptionConfiguration', {}).get('encryptionType')

        image_details = list_repository_images(repository_name, profile=profile, region=region)
        detail = _select_one_detail_per_repository(image_details, skip_tags_lower)
        if not detail:
            continue
        row = _inventory_row_from_detail(
            repository_name,
            repository_uri,
            created_at,
            tag_immutability,
            encryption_type,
            detail,
            skip_tags_lower,
        )
        if row:
            per_repo_rows.append(row)

    selected_latest_targets = len(per_repo_rows)
    image_entries = _dedupe_rows_by_image_digest(per_repo_rows)
    unique_after_dedupe = len(image_entries)

    print(
        f'Repositories found: {repositories_found}\n'
        f'Selected latest targets (one per repository): {selected_latest_targets}\n'
        f'Unique images after dedupe (by imageDigest): {unique_after_dedupe}',
        file=sys.stderr,
    )

    return image_entries


def save_images(image_entries, output_file=DEFAULT_IMAGES_FILE):
    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, 'w') as f:
        json.dump(image_entries, f, indent=2)

    print(f'Saved {len(image_entries)} image entries to {output_file}')


def parse_args():
    parser = argparse.ArgumentParser(
        description='Fetch ECR image metadata and write images.json. '
        'Default: one target per repository (prefer tag latest, else newest imagePushedAt), then dedupe by imageDigest. '
        'Resolves AWS profile from flags/env, config/aws_profile, ~/.aws/config heuristics, or by probing '
        '`aws configure list-profiles` until sts get-caller-identity succeeds (typical after aws sso login).',
    )
    parser.add_argument('--output', '-o', default=DEFAULT_IMAGES_FILE, help='Output JSON file path')
    parser.add_argument('--profile', '-p', help='AWS CLI profile (overrides AWS_PROFILE / AWS_DEFAULT_PROFILE)')
    parser.add_argument('--region', '-r', help='AWS region')
    parser.add_argument(
        '--sso-login',
        action='store_true',
        help='Run aws sso login first (--profile when a profile is resolved; otherwise plain aws sso login).',
    )
    parser.add_argument(
        '--all-tags',
        action='store_true',
        help='Legacy: emit one row per tag per manifest (large images.json). Default is one target per repo + digest dedupe.',
    )
    parser.add_argument(
        '--skip-tags',
        default='',
        help='Comma-separated extra tag names (case-insensitive) to exclude from inventory, in addition to '
        'built-in skips (e.g. buildcache) and FETCH_ECR_SKIP_TAGS.',
    )
    return parser.parse_args()


def main():
    args = parse_args()
    eff = resolved_aws_profile(args.profile, args.region)

    if args.sso_login:
        if not run_sso_login(eff):
            return 1
        _reset_working_profile_probe()
        eff = resolved_aws_profile(args.profile, args.region)

    try:
        ensure_aws_identity(args.profile, args.region)
    except RuntimeError as exc:
        print(f'Error: {exc}', file=sys.stderr)
        if not resolved_aws_profile(args.profile, args.region):
            print(
                '\nNo working AWS profile found. Run **aws sso login --profile YOUR_PROFILE** (same profile as in '
                '~/.aws/config), then retry. Or set **trivy_scanner/config/aws_profile** to that profile name.',
                file=sys.stderr,
            )
        return 1

    eff = resolved_aws_profile(args.profile, args.region)
    if eff and not args.profile and not os.environ.get('AWS_PROFILE') and not os.environ.get('AWS_DEFAULT_PROFILE'):
        from_file = _profile_from_project_config()
        cfg_body = _read_aws_config()
        sole = _sole_profile_with_login_session(cfg_body)
        sole_icc = _sole_identity_center_profile(cfg_body)
        listed = _aws_configure_list_profiles()
        if from_file == eff:
            print(f'Using AWS CLI profile "{eff}" (from trivy_scanner/config/aws_profile).', file=sys.stderr)
        elif sole == eff:
            print(f'Using AWS CLI profile "{eff}" (sole profile with login_session in ~/.aws/config).', file=sys.stderr)
        elif sole_icc == eff:
            print(f'Using AWS CLI profile "{eff}" (sole IAM Identity Center profile in ~/.aws/config).', file=sys.stderr)
        elif len(listed) == 1 and listed[0] == eff:
            print(f'Using AWS CLI profile "{eff}" (only profile from aws configure list-profiles).', file=sys.stderr)
        elif _implicit_default_profile(cfg_body) == eff:
            print(f'Using AWS CLI profile "{eff}" (implicit [default] in ~/.aws/config).', file=sys.stderr)
        elif _cached_working_profile == eff:
            print(f'Using AWS CLI profile "{eff}" (first profile that passed sts get-caller-identity).', file=sys.stderr)

    try:
        extra_skips = [x.strip() for x in args.skip_tags.split(',') if x.strip()] if args.skip_tags else []
        image_entries = collect_images(
            profile=args.profile,
            region=args.region,
            all_tags=args.all_tags,
            extra_skip_tags=extra_skips or None,
        )
        save_images(image_entries, output_file=args.output)
    except RuntimeError as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
