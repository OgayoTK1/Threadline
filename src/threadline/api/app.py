"""FastAPI application.

``create_app`` is the uvicorn entry point (``uvicorn --factory
threadline.api.app:create_app``): it loads settings, checks the API's secret files and
configures logging, so a misconfigured API fails at start-up. ``build_app`` assembles the
app from explicit parts and touches no environment, for tests.
"""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import FastAPI

from threadline.api.health import Check, default_checks
from threadline.api.health import router as health_router
from threadline.core.logging import configure_logging
from threadline.core.settings import get_settings, require_secret_files

API_PREFIX = "/api/v1"  # Core Data Contracts section 12: every route lives under /api/v1
SERVICE = "api"


def build_app(ready_checks: Mapping[str, Check]) -> FastAPI:
    app = FastAPI(title="Threadline", version="0.0.0")
    app.state.ready_checks = ready_checks
    app.include_router(health_router, prefix=API_PREFIX)
    return app


def create_app() -> FastAPI:
    settings = get_settings()
    # Operations section 2: the API holds the master key and the JWT signing key.
    require_secret_files(settings, "kek_file", "jwt_signing_key_file")
    configure_logging(service=SERVICE, level=settings.log_level)
    return build_app(default_checks(settings))
