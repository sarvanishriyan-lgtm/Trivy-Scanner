"""ASGI entrypoint for Uvicorn: ``uvicorn trivy_automation.dashboard.main:app``."""

from trivy_automation.dashboard.web_app import create_app

app = create_app()
