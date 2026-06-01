from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from trivy_automation.config import get_settings
from trivy_automation.dashboard.analytics import (
    apply_filters,
    load_jsonl_resilient,
    severity_summary,
    vulnerabilities_flat,
)
from trivy_automation.dashboard.charts import executive_kpi_trends


def filtered_unique_image_count(filtered: pd.DataFrame) -> int:
    if filtered.empty or "image_uri" not in filtered.columns:
        return 0
    fv = filtered[filtered["severity"] != "SCAN_ERROR"]
    if fv.empty:
        return 0
    return int(fv["image_uri"].nunique())


def _parse_iso_datetime(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _report_mtime_iso(path: Path) -> str | None:
    try:
        if not path.exists():
            return None
        ts = path.stat().st_mtime
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except OSError:
        return None


def _latest_scanned_at_iso(records: list[dict[str, Any]]) -> str | None:
    best_dt: datetime | None = None
    best_raw: str | None = None
    for rec in records:
        raw = rec.get("scanned_at")
        if not isinstance(raw, str) or not raw.strip():
            continue
        dt = _parse_iso_datetime(raw.strip())
        if dt is None:
            continue
        if best_dt is None or dt > best_dt:
            best_dt = dt
            best_raw = raw.strip()
    return best_raw


def compute_activity_timestamp_iso(report_path: Path, records: list[dict[str, Any]]) -> str | None:
    """Latest activity: max(file mtime, newest record scanned_at) for display."""
    candidates: list[datetime] = []
    m = _report_mtime_iso(report_path)
    if m:
        dt = _parse_iso_datetime(m)
        if dt:
            candidates.append(dt)
    latest = _latest_scanned_at_iso(records)
    if latest:
        dt = _parse_iso_datetime(latest)
        if dt:
            candidates.append(dt)
    if not candidates:
        return None
    return max(candidates).astimezone(timezone.utc).isoformat()


@dataclass(frozen=True)
class DashboardSnapshot:
    """Precomputed view model for the dashboard page."""

    records: list[dict[str, Any]]
    df_all: pd.DataFrame
    report_path: Path
    jsonl_skipped_lines: int = 0
    report_mtime_iso: str | None = None
    latest_scanned_at_iso: str | None = None
    last_activity_iso: str | None = None

    @property
    def scan_record_count(self) -> int:
        return len(self.records)

    @property
    def unique_image_count(self) -> int:
        return len({r.get("image_uri") for r in self.records if r.get("image_uri")})

    @property
    def failed_scan_count(self) -> int:
        return sum(1 for r in self.records if r.get("scan_error"))

    @property
    def total_vulnerabilities_all(self) -> int:
        if self.df_all.empty:
            return 0
        return int(len(self.df_all[self.df_all["severity"] != "SCAN_ERROR"]))

    def env_options(self) -> list[str]:
        if self.df_all.empty or "environment" not in self.df_all.columns:
            return []
        return sorted(self.df_all["environment"].dropna().astype(str).unique().tolist())

    def severity_options(self) -> list[str]:
        if self.df_all.empty or "severity" not in self.df_all.columns:
            return []
        return sorted(self.df_all["severity"].dropna().astype(str).unique().tolist())


def default_report_path() -> Path:
    try:
        return Path(get_settings().report_path)
    except Exception:
        return Path("data/scans.jsonl")


def load_snapshot(path: Path | None = None) -> DashboardSnapshot:
    p = Path(path).expanduser() if path is not None else default_report_path()
    try:
        p = p.resolve()
    except OSError:
        pass
    read = load_jsonl_resilient(p)
    records = read.records
    df = vulnerabilities_flat(records)
    mtime_iso = _report_mtime_iso(p)
    latest = _latest_scanned_at_iso(records)
    last_activity = compute_activity_timestamp_iso(p, records)
    return DashboardSnapshot(
        records=records,
        df_all=df,
        report_path=p,
        jsonl_skipped_lines=read.skipped_lines,
        report_mtime_iso=mtime_iso,
        latest_scanned_at_iso=latest,
        last_activity_iso=last_activity,
    )


def build_live_summary(
    snap: DashboardSnapshot,
    *,
    environments: list[str] | None,
    severities: list[str] | None,
    search: str,
) -> dict[str, Any]:
    """JSON-serializable payload for live polling (same filters as the HTML dashboard)."""
    filtered = apply_filters(
        snap.df_all,
        environments=environments,
        severities=severities,
        search=search,
    )
    vuln_only = filtered[filtered["severity"] != "SCAN_ERROR"] if not filtered.empty else filtered
    filtered_vuln_count = int(len(vuln_only))
    sev_filtered = severity_summary(filtered)
    trends = executive_kpi_trends(filtered)
    filtered_images = filtered_unique_image_count(filtered)
    return {
        "scan_record_count": snap.scan_record_count,
        "unique_image_count": snap.unique_image_count,
        "filtered_unique_images": filtered_images,
        "total_vulnerabilities_all": snap.total_vulnerabilities_all,
        "filtered_vulnerability_count": filtered_vuln_count,
        "failed_scan_count": snap.failed_scan_count,
        "jsonl_skipped_lines": snap.jsonl_skipped_lines,
        "report_path": str(snap.report_path),
        "report_mtime_iso": snap.report_mtime_iso,
        "latest_scanned_at_iso": snap.latest_scanned_at_iso,
        "last_updated_iso": snap.last_activity_iso,
        "severity_filtered": sev_filtered,
        "kpi_critical": int(sev_filtered.get("CRITICAL", 0)),
        "kpi_high": int(sev_filtered.get("HIGH", 0)),
        "trends": dict(trends),
    }


def filtered_frame(
    snap: DashboardSnapshot,
    *,
    environments: list[str] | None,
    severities: list[str] | None,
    search: str,
) -> pd.DataFrame:
    return apply_filters(
        snap.df_all,
        environments=environments,
        severities=severities,
        search=search,
    )


def display_columns() -> list[str]:
    """Columns for executive table + CSV export."""
    return [
        "environment",
        "image_uri",
        "pkg_name",
        "vulnerability_id",
        "severity",
        "status",
        "fixed_version",
    ]
