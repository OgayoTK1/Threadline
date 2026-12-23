"""FastAPI application factory. Run with ``uvicorn --factory threadline.api.app:create_app``."""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import FastAPI

from threadline.api.health import Check, default_checks
from threadline.api.health import router as health_router
from threadline.core.settings import get_settings

API_PREFIX = "/api/v1"  # Core Data Contracts section 12: every route lives under /api/v1


def create_app(ready_checks: Mapping[str, Check] | None = None) -> FastAPI:
    app = FastAPI(title="Threadline", version="0.0.0")
    app.state.ready_checks = (
        ready_checks if ready_checks is not None else default_checks(get_settings())
    )
    app.include_router(health_router, prefix=API_PREFIX)
    return app
