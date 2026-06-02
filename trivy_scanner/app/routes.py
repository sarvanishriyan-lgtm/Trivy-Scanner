import json
import os
import re
import glob
from collections import defaultdict
from flask import Blueprint, render_template, jsonify, request, send_file
import pandas as pd
from io import BytesIO
from openpyxl import Workbook
from openpyxl.utils.dataframe import dataframe_to_rows

main_bp = Blueprint('main', __name__)

# Shared volume: set TRIVY_WORKSPACE=/data so scanner and dashboard use the same output tree.
_workspace = os.environ.get('TRIVY_WORKSPACE', '').strip()
OUTPUT_DIR = (
    os.path.join(_workspace, 'output')
    if _workspace
    else os.path.join(os.path.dirname(os.path.dirname(__file__)), 'output')
)

_SCAN_RUN_DIR_RE = re.compile(r'^(\d{8})_scan(\d+)$')
# Excel sheet names: max 30 chars; no : \ / ? * [ ]
_EXCEL_INVALID_SHEET_CHARS_RE = re.compile(r'[:\\/?*\[\]]')
_EXCEL_SHEET_NAME_MAX_LEN = 30


def _image_repo_label(image_uri):
    """Drop registry host; keep repository path (and tag if present)."""
    if not image_uri:
        return 'unknown'
    s = str(image_uri).strip()
    slash = s.find('/')
    if slash >= 0 and slash < len(s) - 1:
        return s[slash + 1 :]
    return s


def _excel_safe_sheet_name(image_uri, used_lower):
    """
    Build a unique Excel tab name from an ECR image URI.
    used_lower tracks taken names (Excel treats sheet names as case-insensitive).
    """
    label = _image_repo_label(image_uri)
    name = _EXCEL_INVALID_SHEET_CHARS_RE.sub('-', label)
    name = name.replace('/', '-').replace('\\', '-').strip()
    if not name:
        name = 'image'
    name = name[:_EXCEL_SHEET_NAME_MAX_LEN]
    base = name
    if name.lower() not in used_lower:
        used_lower.add(name.lower())
        return name
    n = 2
    while True:
        suffix = f'_{n}'
        trimmed = (base[: _EXCEL_SHEET_NAME_MAX_LEN - len(suffix)] + suffix)[:_EXCEL_SHEET_NAME_MAX_LEN]
        if trimmed.lower() not in used_lower:
            used_lower.add(trimmed.lower())
            return trimmed
        n += 1


def _vulnerability_export_columns():
    return [
        'Image', 'Package', 'CVE ID', 'Severity', 'Installed Version',
        'Fixed Version', 'Description', 'Fix Available',
    ]


def _export_group_key(vuln):
    """
    Key used to split Excel tabs: full image URI (ArtifactName), else scan output folder name.
    """
    image = (vuln.get('image') or '').strip()
    if image and image.lower() != 'unknown':
        return image
    return (vuln.get('repository') or 'unknown').strip()


def _vulnerabilities_to_dataframe(vulns):
    columns = _vulnerability_export_columns()
    if not vulns:
        return pd.DataFrame(columns=columns)
    return pd.DataFrame([
        {
            'Image': v['image'],
            'Package': v['package'],
            'CVE ID': v['vulnerability_id'],
            'Severity': v['severity'],
            'Installed Version': v['installed_version'],
            'Fixed Version': v['fixed_version'],
            'Description': v['description'],
            'Fix Available': 'Yes' if v['fix_available'] else 'No',
        }
        for v in vulns
    ])


def list_scan_run_directories(profile_output_dir):
    """Subfolders named YYYYMMDD_scanNN (newest date + highest scan number first)."""
    if not os.path.isdir(profile_output_dir):
        return []
    names = [
        n
        for n in os.listdir(profile_output_dir)
        if os.path.isdir(os.path.join(profile_output_dir, n)) and _SCAN_RUN_DIR_RE.match(n)
    ]

    def sort_key(rid):
        m = _SCAN_RUN_DIR_RE.match(rid)
        return (m.group(1), int(m.group(2)))

    return sorted(names, key=sort_key, reverse=True)


def resolve_scan_reports_base_dir(profile, run=None):
    """
    Directory whose subtree contains Trivy JSON: either output/<profile>/ (legacy) or
    output/<profile>/<YYYYMMDD_scanNN>/ for a specific or latest run.
    """
    profile_output_dir = os.path.join(OUTPUT_DIR, profile)
    runs = list_scan_run_directories(profile_output_dir)

    if run is not None and str(run).strip() != '':
        run = str(run).strip()
        if not _SCAN_RUN_DIR_RE.match(run):
            raise ValueError(f'Invalid scan run id "{run}". Expected YYYYMMDD_scanNN.')
        candidate = os.path.join(profile_output_dir, run)
        if not os.path.isdir(candidate):
            raise ValueError(f'Unknown scan run "{run}" for profile "{profile}".')
        return candidate

    if runs:
        return os.path.join(profile_output_dir, runs[0])
    return profile_output_dir


def load_vulnerabilities(profile='dev', run=None):
    """Load Trivy JSON under output/<profile>/, or output/<profile>/<run>/ when run dirs exist."""
    vulnerabilities = []
    images_metadata = {}

    base_dir = resolve_scan_reports_base_dir(profile, run=run)

    json_files = glob.glob(os.path.join(base_dir, '**/*.json'), recursive=True)

    for json_file in json_files:
        if os.path.basename(json_file) == 'scan_run_meta.json':
            continue
        try:
            with open(json_file, 'r') as f:
                data = json.load(f)

            # Skip files with scan errors
            if 'scan_error' in data:
                continue

            image_name = data.get('ArtifactName', 'unknown')
            repository_folder = os.path.basename(os.path.dirname(json_file))

            # Store metadata about the image
            if image_name not in images_metadata:
                images_metadata[image_name] = {
                    'repository': data.get('Metadata', {}).get('Repo', repository_folder),
                    'scanned_at': data.get('CreatedAt', ''),
                    'artifact_id': data.get('ArtifactID', ''),
                }

            # Parse vulnerabilities
            if 'Results' in data:
                for result in data['Results']:
                    if 'Vulnerabilities' in result:
                        for vuln in result['Vulnerabilities']:
                            v = {
                                'image': image_name,
                                'repository': repository_folder,
                                'package': vuln.get('PkgName', ''),
                                'vulnerability_id': vuln.get('VulnerabilityID', ''),
                                'severity': vuln.get('Severity', 'UNKNOWN'),
                                'installed_version': vuln.get('InstalledVersion', ''),
                                'fixed_version': vuln.get('FixedVersion', ''),
                                'description': vuln.get('Description', ''),
                                'title': vuln.get('Title', ''),
                                'cvss_score': vuln.get('CVSS', {}).get('nvd', {}).get('V3Score', 'N/A'),
                                'references': vuln.get('References', []),
                                'fix_available': bool(vuln.get('FixedVersion')),
                            }
                            vulnerabilities.append(v)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Error parsing {json_file}: {e}")

    return vulnerabilities, images_metadata


@main_bp.route('/')
def dashboard():
    """Render the main dashboard page."""
    return render_template('dashboard.html')


@main_bp.route('/api/vulnerabilities')
def api_vulnerabilities():
    """API endpoint to fetch vulnerabilities with optional filtering and pagination."""
    profile = request.args.get('profile', 'dev')  # Default to dev
    run = request.args.get('run', '').strip() or None
    try:
        vulns, _ = load_vulnerabilities(profile, run=run)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    # Get filter parameters
    severity_filter = request.args.get('severity', '').upper()
    search_term = request.args.get('search', '').lower()
    page = request.args.get('page', 1, type=int)
    page_size = request.args.get('page_size', 100, type=int)

    # Apply filters
    filtered = vulns
    if severity_filter and severity_filter != 'ALL':
        filtered = [v for v in filtered if v['severity'] == severity_filter]

    if search_term:
        filtered = [
            v for v in filtered
            if search_term in v['image'].lower() or
               search_term in v['package'].lower() or
               search_term in v['vulnerability_id'].lower()
        ]

    # Sort by severity (CRITICAL > HIGH > MEDIUM > LOW)
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
    filtered = sorted(filtered, key=lambda x: (severity_order.get(x['severity'], 5), x['image']))

    # Calculate pagination
    total_items = len(filtered)
    total_pages = (total_items + page_size - 1) // page_size
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated = filtered[start_idx:end_idx]

    return jsonify({
        'items': paginated,
        'page': page,
        'page_size': page_size,
        'total_items': total_items,
        'total_pages': total_pages
    })


@main_bp.route('/api/stats')
def api_stats():
    """API endpoint for dashboard statistics."""
    profile = request.args.get('profile', 'dev')
    run = request.args.get('run', '').strip() or None
    try:
        vulns, images_metadata = load_vulnerabilities(profile, run=run)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    severity_counts = defaultdict(int)
    for v in vulns:
        severity_counts[v['severity']] += 1

    unique_images = set(v['image'] for v in vulns)

    # Top images by vulnerability count
    image_vuln_count = defaultdict(int)
    for v in vulns:
        image_vuln_count[v['image']] += 1

    top_images = sorted(image_vuln_count.items(), key=lambda x: x[1], reverse=True)[:10]

    stats = {
        'images_scanned': len(unique_images),
        'total_vulnerabilities': len(vulns),
        'severity_counts': dict(severity_counts),
        'top_images': [{'image': img, 'count': cnt} for img, cnt in top_images],
    }

    return jsonify(stats)


@main_bp.route('/api/cve/<cve_id>')
def api_cve_details(cve_id):
    """API endpoint for CVE details."""
    profile = request.args.get('profile', 'dev')
    run = request.args.get('run', '').strip() or None
    try:
        vulns, images_metadata = load_vulnerabilities(profile, run=run)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    cve_vulns = [v for v in vulns if v['vulnerability_id'] == cve_id]

    if not cve_vulns:
        return jsonify({'error': 'CVE not found'}), 404

    # Aggregate info from all instances of this CVE
    first = cve_vulns[0]
    affected_images = list(set(v['image'] for v in cve_vulns))

    details = {
        'cve_id': cve_id,
        'title': first['title'],
        'description': first['description'],
        'severity': first['severity'],
        'cvss_score': first['cvss_score'],
        'affected_images': affected_images,
        'references': first['references'],
        'instances': cve_vulns,
    }

    return jsonify(details)


@main_bp.route('/api/scan-runs')
def api_scan_runs():
    """List dated scan-run folders (YYYYMMDD_scanNN) for a profile, newest first."""
    profile = request.args.get('profile', 'dev')
    profile_dir = os.path.join(OUTPUT_DIR, profile)
    runs = list_scan_run_directories(profile_dir)
    return jsonify({
        'runs': runs,
        'default_run': runs[0] if runs else None,
    })


@main_bp.route('/api/export')
def api_export():
    """Export vulnerabilities as Excel with one openpyxl worksheet per ECR image."""
    profile = request.args.get('profile', 'dev')
    run = request.args.get('run', '').strip() or None
    try:
        vulns, _ = load_vulnerabilities(profile, run=run)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    # 1–2) Unique image keys (ArtifactName URI, or repository folder from scan output).
    unique_image_names = sorted({_export_group_key(v) for v in vulns})

    # Workbook with no default Sheet1 — each image gets create_sheet().
    workbook = Workbook()
    if workbook.sheetnames:
        workbook.remove(workbook.active)

    used_sheet_names = set()

    if not unique_image_names:
        worksheet = workbook.create_sheet(title='No data')
        for row in dataframe_to_rows(_vulnerabilities_to_dataframe([]), index=False, header=True):
            worksheet.append(row)
    else:
        # 3–6) Separate loop: filter per image, sanitize name, explicit new worksheet.
        for image_key in unique_image_names:
            image_only_vulns = [v for v in vulns if _export_group_key(v) == image_key]
            sheet_name = _excel_safe_sheet_name(image_key, used_sheet_names)
            worksheet = workbook.create_sheet(title=sheet_name)
            image_df = _vulnerabilities_to_dataframe(image_only_vulns)
            for row in dataframe_to_rows(image_df, index=False, header=True):
                worksheet.append(row)

    buf = BytesIO()
    workbook.save(buf)
    buf.seek(0)

    suffix = f'_{run}' if run else ''
    filename = f'vulnerability_report_{profile}{suffix}.xlsx'

    return send_file(
        buf,
        as_attachment=True,
        download_name=filename,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    )


@main_bp.route('/api/profiles')
def api_profiles():
    """API endpoint to get available profiles/environments."""
    try:
        # Get all subdirectories in output directory
        profiles = []
        if os.path.exists(OUTPUT_DIR):
            profiles = [d for d in os.listdir(OUTPUT_DIR)
                       if os.path.isdir(os.path.join(OUTPUT_DIR, d))]

        # Sort profiles with dev first, then alphabetically
        profiles.sort(key=lambda x: (0 if x == 'dev' else 1, x))

        return jsonify({
            'profiles': profiles,
            'default': 'dev'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500