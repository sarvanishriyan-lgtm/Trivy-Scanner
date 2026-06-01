from __future__ import annotations

from typing import Any

import pandas as pd


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ff5c5c",
    "HIGH": "#ff9f43",
    "MEDIUM": "#54a0ff",
    "LOW": "#1dd1a1",
    "UNKNOWN": "#8395a7",
}


def _normalize_severity(value: object) -> str:
    s = str(value or "").strip().upper()
    return s if s in SEVERITY_ORDER else "UNKNOWN"


def severity_bar_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Chart.js bar chart payload: single dataset."""
    if filtered.empty:
        return {"labels": SEVERITY_ORDER, "data": [0] * len(SEVERITY_ORDER), "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]}
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty:
        return {"labels": SEVERITY_ORDER, "data": [0] * len(SEVERITY_ORDER), "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]}
    fv = fv.copy()
    fv["severity_norm"] = fv["severity"].fillna("").map(_normalize_severity)
    counts = fv["severity_norm"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
    return {
        "labels": SEVERITY_ORDER,
        "data": [int(x) for x in counts.tolist()],
        "colors": [SEVERITY_COLORS[s] for s in SEVERITY_ORDER],
    }


def environment_stacked_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Chart.js stacked bar: labels = environments, one dataset per severity."""
    if filtered.empty:
        return {"labels": [], "datasets": []}
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty:
        return {"labels": [], "datasets": []}
    fv = fv.copy()
    fv["environment"] = fv["environment"].fillna("").astype(str)
    fv["severity_norm"] = fv["severity"].fillna("").map(_normalize_severity)
    envs = sorted(fv["environment"].unique().tolist())
    counts = (
        fv.groupby(["environment", "severity_norm"], dropna=False)
        .size()
        .reset_index(name="n")
    )
    matrix: dict[str, dict[str, int]] = {e: {s: 0 for s in SEVERITY_ORDER} for e in envs}
    for _, row in counts.iterrows():
        e = str(row["environment"])
        s = str(row["severity_norm"])
        if e in matrix and s in matrix[e]:
            matrix[e][s] = int(row["n"])
    datasets: list[dict[str, Any]] = []
    for sev in SEVERITY_ORDER:
        datasets.append(
            {
                "label": sev,
                "data": [matrix[e][sev] for e in envs],
                "backgroundColor": SEVERITY_COLORS[sev],
            },
        )
    return {"labels": envs, "datasets": datasets}


# Executive dashboard — severity colors (badges / donut): Critical red, High orange, Medium yellow, Low blue
EXEC_SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
}


def severity_doughnut_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Chart.js doughnut: CHML only."""
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    if filtered.empty:
        return {"labels": order, "data": [0, 0, 0, 0], "colors": [EXEC_SEVERITY_COLORS[k] for k in order]}
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty:
        return {"labels": order, "data": [0, 0, 0, 0], "colors": [EXEC_SEVERITY_COLORS[k] for k in order]}
    fv = fv.copy()
    fv["severity_norm"] = fv["severity"].fillna("").map(_normalize_severity)
    counts = fv["severity_norm"].value_counts()
    data = [int(counts.get(k, 0)) for k in order]
    return {"labels": order, "data": data, "colors": [EXEC_SEVERITY_COLORS[k] for k in order]}


def scan_trend_line_chart(filtered: pd.DataFrame) -> dict[str, Any]:
    """Findings count per calendar day (UTC) for line chart."""
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty or "scanned_at" not in fv.columns:
        return {"labels": [], "data": []}
    fv = fv.copy()
    fv["dt"] = pd.to_datetime(fv["scanned_at"], errors="coerce", utc=True)
    fv = fv.dropna(subset=["dt"])
    if fv.empty:
        return {"labels": [], "data": []}
    fv["day"] = fv["dt"].dt.strftime("%Y-%m-%d")
    g = fv.groupby("day", as_index=False).size()
    g = g.rename(columns={"size": "n"}).sort_values("day")
    return {"labels": g["day"].astype(str).tolist(), "data": [int(x) for x in g["n"].tolist()]}


def _truncate_label(uri: str, max_len: int = 42) -> str:
    u = str(uri or "")
    if len(u) <= max_len:
        return u
    return u[: max_len // 2 - 1] + "…" + u[-(max_len // 2 - 2) :]


def top_vulnerable_images_chart(filtered: pd.DataFrame, top_n: int = 8) -> dict[str, Any]:
    """Horizontal bar: top images by finding count."""
    fv = filtered[filtered["severity"] != "SCAN_ERROR"].copy()
    if fv.empty or "image_uri" not in fv.columns:
        return {"labels": [], "labels_full": [], "data": []}
    c = fv.groupby(fv["image_uri"].fillna("").astype(str)).size().sort_values(ascending=False).head(top_n)
    labels_full = c.index.tolist()
    labels = [_truncate_label(x) for x in labels_full]
    return {"labels": labels, "labels_full": labels_full, "data": [int(x) for x in c.values]}


def _pct_change(last: float, prev: float) -> str:
    if prev == 0:
        return "↑ new" if last > 0 else "—"
    p = 100.0 * (last - prev) / prev
    if abs(p) < 0.05:
        return "flat"
    arrow = "↑" if p > 0 else "↓"
    return f"{arrow} {abs(p):.1f}%"


def executive_kpi_trends(filtered: pd.DataFrame) -> dict[str, str]:
    """Day-over-day hint for KPI strip (last two UTC days with activity)."""
    out = {"images": "—", "vulns": "—", "critical": "—", "high": "—"}
    if filtered.empty or "scanned_at" not in filtered.columns:
        return out
    fv = filtered.copy()
    fv["dt"] = pd.to_datetime(fv["scanned_at"], errors="coerce", utc=True)
    fv = fv.dropna(subset=["dt"])
    if fv.empty:
        return out
    fv["day"] = fv["dt"].dt.normalize()

    def last_two(series: pd.Series) -> tuple[float, float] | None:
        if len(series) < 2:
            return None
        s = series.sort_index()
        return float(s.iloc[-1]), float(s.iloc[-2])

    v = fv[fv["severity"] != "SCAN_ERROR"]
    vuln_by_day = v.groupby("day").size()
    pair = last_two(vuln_by_day)
    if pair:
        out["vulns"] = _pct_change(pair[0], pair[1])

    img_per_day = fv.drop_duplicates(subset=["day", "image_uri"]).groupby("day")["image_uri"].nunique()
    pair = last_two(img_per_day)
    if pair:
        out["images"] = _pct_change(pair[0], pair[1])

    crit_by = fv[fv["severity"] == "CRITICAL"].groupby("day").size()
    pair = last_two(crit_by)
    if pair:
        out["critical"] = _pct_change(pair[0], pair[1])

    high_by = fv[fv["severity"] == "HIGH"].groupby("day").size()
    pair = last_two(high_by)
    if pair:
        out["high"] = _pct_change(pair[0], pair[1])

    return out
