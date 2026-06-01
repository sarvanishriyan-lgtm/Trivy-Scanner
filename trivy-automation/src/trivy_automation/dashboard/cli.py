from __future__ import annotations

import os


def cli() -> None:
    """Run the FastAPI dashboard with Uvicorn (``trivy-dashboard`` console script)."""
    import uvicorn

    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(
        "trivy_automation.dashboard.main:app",
        host=host,
        port=port,
        factory=False,
        reload=os.environ.get("UVICORN_RELOAD", "").lower() in ("1", "true", "yes"),
    )


if __name__ == "__main__":
    cli()
