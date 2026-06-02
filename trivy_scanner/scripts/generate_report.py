#!/usr/bin/env python3
"""
Build a multi-sheet Excel vulnerability report from on-disk Trivy JSON (Phase 2 output).

Data source: NOT a database — reads raw Trivy JSON files under:
  output/<profile>/[<YYYYMMDD_scanNN>/]<repository>/*.json
(or $TRIVY_WORKSPACE/output/... when set)

Run from trivy_scanner/ (recommended):
  python3 scripts/generate_report.py --profile dev
  python3 scripts/generate_report.py --profile dev --run 20250601_scan01 -o reports/scan.xlsx
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from collections import defaultdict

from openpyxl import Workbook
from openpyxl.utils import get_column_letter

_SCAN_RUN_DIR_RE = re.compile(r'^(\d{8})_scan(\d+)$')
_EXCEL_INVALID_SHEET_CHARS_RE = re.compile(r'[:\\/?*\[\]]')
_EXCEL_SHEET_NAME_MAX_LEN = 30

SEVERITY_ORDER = {
    'CRITICAL': 0,
    'HIGH': 1,
    'MEDIUM': 2,
    'LOW': 3,
    'UNKNOWN': 4,
}

REPORT_COLUMNS = (
    'library_package',
    'vulnerability',
    'installed_version',
    'fixed_version',
    'severity',
    'description',
)


def _package_root_dir() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _output_root() -> str:
    workspace = os.environ.get('TRIVY_WORKSPACE', '').strip()
    if workspace:
        return os.path.join(workspace, 'output')
    return os.path.join(_package_root_dir(), 'output')


def list_scan_run_directories(profile_output_dir: str) -> list[str]:
    if not os.path.isdir(profile_output_dir):
        return []
    names = [
        n
        for n in os.listdir(profile_output_dir)
        if os.path.isdir(os.path.join(profile_output_dir, n)) and _SCAN_RUN_DIR_RE.match(n)
    ]

    def sort_key(rid: str):
        m = _SCAN_RUN_DIR_RE.match(rid)
        assert m
        return (m.group(1), int(m.group(2)))

    return sorted(names, key=sort_key, reverse=True)


def resolve_scan_reports_base_dir(profile: str, run: str | None) -> str:
    profile_output_dir = os.path.join(_output_root(), profile)
    runs = list_scan_run_directories(profile_output_dir)

    if run is not None and str(run).strip():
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


def core_image_name(image_uri: str) -> str:
    """Strip ECR registry host and image tag/digest; keep repository path only."""
    if not image_uri:
        return 'unknown'
    s = str(image_uri).strip()
    slash = s.find('/')
    if slash >= 0 and slash < len(s) - 1:
        s = s[slash + 1 :]
    if '@' in s:
        s = s.split('@', 1)[0]
    elif ':' in s:
        s = s.rsplit(':', 1)[0]
    return s or 'unknown'


def export_group_key(vuln: dict) -> str:
    image = (vuln.get('image') or '').strip()
    if image and image.lower() != 'unknown':
        return image
    return (vuln.get('repository') or 'unknown').strip()


def excel_safe_sheet_name(image_key: str, used_lower: set[str]) -> str:
    label = core_image_name(image_key)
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
        trimmed = (base[: _EXCEL_SHEET_NAME_MAX_LEN - len(suffix)] + suffix)[
            :_EXCEL_SHEET_NAME_MAX_LEN
        ]
        if trimmed.lower() not in used_lower:
            used_lower.add(trimmed.lower())
            return trimmed
        n += 1


def load_vulnerabilities_from_json(base_dir: str) -> list[dict]:
    """Parse Trivy JSON files under base_dir into flat vulnerability dicts."""
    vulnerabilities: list[dict] = []
    json_files = glob.glob(os.path.join(base_dir, '**', '*.json'), recursive=True)

    for json_file in json_files:
        if os.path.basename(json_file) == 'scan_run_meta.json':
            continue
        try:
            with open(json_file, encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            print(f'Warning: skip {json_file}: {exc}', file=sys.stderr)
            continue

        if 'scan_error' in data:
            continue

        image_name = data.get('ArtifactName', 'unknown')
        repository_folder = os.path.basename(os.path.dirname(json_file))

        for result in data.get('Results') or []:
            for vuln in result.get('Vulnerabilities') or []:
                vulnerabilities.append(
                    {
                        'image': image_name,
                        'repository': repository_folder,
                        'library_package': vuln.get('PkgName', ''),
                        'vulnerability': vuln.get('VulnerabilityID', ''),
                        'installed_version': vuln.get('InstalledVersion', ''),
                        'fixed_version': vuln.get('FixedVersion', ''),
                        'severity': vuln.get('Severity', 'UNKNOWN'),
                        'description': vuln.get('Description', ''),
                    }
                )

    return vulnerabilities


def sort_rows(rows: list[dict]) -> list[dict]:
    return sorted(
        rows,
        key=lambda r: (
            SEVERITY_ORDER.get(str(r.get('severity', '')).upper(), 99),
            r.get('library_package', ''),
            r.get('vulnerability', ''),
        ),
    )


def autofit_columns(worksheet, description_max_width: int = 50) -> None:
    for col_idx, column_cells in enumerate(worksheet.columns, 1):
        header = column_cells[0].value
        max_len = len(str(header)) if header else 0
        for cell in column_cells[1:]:
            if cell.value is not None:
                max_len = max(max_len, len(str(cell.value)))
        if header == 'description':
            width = min(max_len + 2, description_max_width)
        else:
            width = min(max_len + 2, 80)
        worksheet.column_dimensions[get_column_letter(col_idx)].width = max(width, 10)


def write_workbook(vulnerabilities: list[dict], output_path: str) -> tuple[int, int]:
    """
    One worksheet per unique image. Returns (sheet_count, row_count).
    """
    unique_image_names = sorted({export_group_key(v) for v in vulnerabilities})

    workbook = Workbook()
    if workbook.sheetnames:
        workbook.remove(workbook.active)

    used_sheet_names: set[str] = set()
    total_rows = 0

    if not unique_image_names:
        ws = workbook.create_sheet(title='No data')
        ws.append(list(REPORT_COLUMNS))
        autofit_columns(ws)
    else:
        for image_key in unique_image_names:
            image_rows = [v for v in vulnerabilities if export_group_key(v) == image_key]
            image_rows = sort_rows(image_rows)
            sheet_name = excel_safe_sheet_name(image_key, used_sheet_names)
            ws = workbook.create_sheet(title=sheet_name)
            ws.append(list(REPORT_COLUMNS))
            for row in image_rows:
                ws.append([row.get(col, '') for col in REPORT_COLUMNS])
                total_rows += 1
            autofit_columns(ws)

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    workbook.save(output_path)
    return len(workbook.sheetnames), total_rows


def default_output_path(profile: str, run: str | None) -> str:
    suffix = f'_{run}' if run else ''
    return os.path.join(_package_root_dir(), f'vulnerability_report_{profile}{suffix}.xlsx')


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Generate a multi-sheet Excel report from Trivy JSON scan output on disk.',
    )
    parser.add_argument(
        '--profile',
        default=os.environ.get('SCAN_PROFILE', 'dev'),
        help='Output profile folder under output/ (default: dev or $SCAN_PROFILE)',
    )
    parser.add_argument(
        '--run',
        default=None,
        help='Scan run folder YYYYMMDD_scanNN (default: latest run for profile)',
    )
    parser.add_argument(
        '--input-dir',
        default=None,
        help='Override: read Trivy JSON directly from this directory tree',
    )
    parser.add_argument(
        '-o',
        '--output',
        default=None,
        help='Output .xlsx path (default: trivy_scanner/vulnerability_report_<profile>[_<run>].xlsx)',
    )
    parser.add_argument(
        '--list-runs',
        action='store_true',
        help='List available scan runs for --profile and exit',
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    profile = args.profile

    profile_dir = os.path.join(_output_root(), profile)
    if args.list_runs:
        runs = list_scan_run_directories(profile_dir)
        if not runs:
            print(f'No scan runs under {profile_dir}')
        for run_id in runs:
            print(run_id)
        return 0

    if args.input_dir:
        base_dir = os.path.abspath(args.input_dir)
        if not os.path.isdir(base_dir):
            print(f'Error: input directory not found: {base_dir}', file=sys.stderr)
            return 1
        run_label = None
    else:
        try:
            base_dir = resolve_scan_reports_base_dir(profile, args.run)
        except ValueError as exc:
            print(f'Error: {exc}', file=sys.stderr)
            return 1
        run_label = args.run or (list_scan_run_directories(profile_dir)[0] if list_scan_run_directories(profile_dir) else None)

    if not os.path.isdir(base_dir):
        print(f'Error: scan data directory not found: {base_dir}', file=sys.stderr)
        print('Run Phase 2 (scan_images.py) first, or pass --input-dir.', file=sys.stderr)
        return 1

    output_path = args.output or default_output_path(profile, run_label)
    print(f'Reading Trivy JSON from: {base_dir}')
    vulnerabilities = load_vulnerabilities_from_json(base_dir)
    print(f'Loaded {len(vulnerabilities)} vulnerability row(s)')

    sheet_count, row_count = write_workbook(vulnerabilities, output_path)
    print(f'Wrote {output_path}')
    print(f'  Worksheets: {sheet_count}')
    print(f'  Data rows:  {row_count}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
