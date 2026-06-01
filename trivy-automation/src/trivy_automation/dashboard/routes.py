from __future__ import annotations

import json
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from trivy_automation.dashboard.charts import (
    executive_kpi_trends,
    scan_trend_line_chart,
    severity_doughnut_chart,
    top_vulnerable_images_chart,
)
from trivy_automation.dashboard.service import (
    DashboardSnapshot,
    build_live_summary,
    default_report_path,
    display_columns,
    filtered_frame,
    filtered_unique_image_count,
    load_snapshot,
)
from trivy_automation.dashboard.analytics import severity_summary

router = APIRouter()

_jinja_templates: Jinja2Templates | None = None


def _get_jinja_templates() -> Jinja2Templates:
    global _jinja_templates
    if _jinja_templates is None:
        _jinja_templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
    return _jinja_templates


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/api/live-summary")
async def api_live_summary(
    report: str | None = Query(default=None, description="Path to JSONL report"),
    env: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    q: str = Query(default=""),
) -> dict:
    """Poll-friendly snapshot while a scanner appends to the JSONL file (partial lines skipped)."""
    snap = _snapshot_for_path(report)
    return build_live_summary(
        snap,
        environments=env if env else None,
        severities=severity if severity else None,
        search=q,
    )


def _snapshot_for_path(report_path: str | None) -> DashboardSnapshot:
    p = Path(report_path).expanduser() if report_path else default_report_path()
    return load_snapshot(p)


def _fmt_int(n: int) -> str:
    return f"{int(n):,}"


def _format_timestamp_display(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%d %b %Y · %H:%M") + " UTC"
    except ValueError:
        return iso


@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    report: str | None = Query(default=None, description="Path to JSONL report"),
    env: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    q: str = Query(default=""),
) -> HTMLResponse:
    templates = _get_jinja_templates()
    snap = _snapshot_for_path(report)

    env_filter = env if env else None
    sev_filter = severity if severity else None
    filtered = filtered_frame(snap, environments=env_filter, severities=sev_filter, search=q)

    vuln_only = filtered[filtered["severity"] != "SCAN_ERROR"] if not filtered.empty else filtered
    filtered_vuln_count = int(len(vuln_only))

    sev_filtered = severity_summary(filtered)
    trends = executive_kpi_trends(filtered)
    filtered_unique_images = filtered_unique_image_count(filtered)
    chart_donut = severity_doughnut_chart(filtered)
    chart_trend = scan_trend_line_chart(filtered)
    chart_top = top_vulnerable_images_chart(filtered)

    cols = display_columns()
    table_df = filtered[cols] if not filtered.empty else filtered

    live_cfg = {"report": str(snap.report_path), "query": request.url.query}
    last_updated_display = _format_timestamp_display(snap.last_activity_iso)
    context = {
        "request": request,
        "snap": snap,
        "fmt_int": _fmt_int,
        "last_updated_display": last_updated_display,
        "report_path_str": str(snap.report_path),
        "env_options": snap.env_options(),
        "severity_options": snap.severity_options(),
        "selected_env": env or [],
        "selected_severity": severity or [],
        "search_q": q,
        "filtered_vuln_count": filtered_vuln_count,
        "filtered_unique_images": filtered_unique_images,
        "sev_filtered": sev_filtered,
        "trends": trends,
        "table_rows": table_df.to_dict(orient="records") if not table_df.empty else [],
        "chart_donut_json": json.dumps(chart_donut),
        "chart_trend_json": json.dumps(chart_trend),
        "chart_top_images_json": json.dumps(chart_top),
        "has_data": bool(snap.records),
        "live_config_json": json.dumps(live_cfg),
    }
    return templates.TemplateResponse(request, "dashboard.html", context)


@router.get("/export.csv")
async def export_csv(
    report: str | None = Query(default=None),
    env: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    q: str = Query(default=""),
) -> Response:
    snap = _snapshot_for_path(report)
    filtered = filtered_frame(
        snap,
        environments=env if env else None,
        severities=severity if severity else None,
        search=q,
    )
    cols = display_columns()
    buf = StringIO()
    (filtered[cols] if not filtered.empty else filtered).to_csv(buf, index=False)
    body = buf.getvalue().encode("utf-8")
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="trivy_filtered_export.csv"'},
    )
