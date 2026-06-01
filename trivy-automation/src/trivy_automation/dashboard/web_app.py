from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from trivy_automation.dashboard.routes import router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Trivy Automation",
        description="Vulnerability dashboard for Phase 1 JSONL scan reports",
        version="0.2.0",
    )
    app.include_router(router)
    static_dir = Path(__file__).parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    return app
