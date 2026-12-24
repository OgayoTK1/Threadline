"""FastAPI application.

``create_app`` is the uvicorn entry point (``uvicorn --factory
threadline.api.app:create_app``): it loads settings, checks the API's secret files,
configures logging and builds the shared context, so a misconfigured API fails at
start-up. ``build_app`` assembles the app from explicit parts and reads no environment.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from threadline.api.deps import AppContext
from threadline.api.errors import install_error_handlers
from threadline.api.health import Check, default_checks
from threadline.api.health import router as health_router
from threadline.api.routes import auth, uploads, workspace
from threadline.core.files import LocalFileStore
from threadline.core.logging import configure_logging
from threadline.core.settings import get_settings, require_secret_files
from threadline.db.urls import sqlalchemy_url
from threadline.security.keys import key_provider_for
from threadline.security.sessions import TokenSigner

API_PREFIX = "/api/v1"  # Core Data Contracts section 12: every route lives under /api/v1
SERVICE = "api"
PUBLIC_ROUTES = frozenset(
    {
        ("POST", f"{API_PREFIX}/auth/signup"),
        ("POST", f"{API_PREFIX}/auth/login"),
        ("POST", f"{API_PREFIX}/auth/refresh"),
        ("GET", f"{API_PREFIX}/health"),
        ("GET", f"{API_PREFIX}/ready"),
    }
)  # Contracts section 12: every other endpoint requires a bearer access token


def build_app(ready_checks: Mapping[str, Check], ctx: AppContext | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if ctx is not None:
            await ctx.engine.dispose()

    app = FastAPI(title="Threadline", version="0.0.0", lifespan=lifespan)
    app.state.ready_checks = ready_checks
    app.state.ctx = ctx
    install_error_handlers(app)
    app.include_router(health_router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(workspace.router, prefix=API_PREFIX)
    app.include_router(uploads.router, prefix=API_PREFIX)
    return app


def create_app() -> FastAPI:
    settings = get_settings()
    # Operations section 2: the API holds the master key and the JWT signing key.
    require_secret_files(settings, "kek_file", "jwt_signing_key_file")
    configure_logging(service=SERVICE, level=settings.log_level)
    ctx = AppContext(
        engine=create_async_engine(sqlalchemy_url(settings.meta_dsn()), pool_pre_ping=True),
        signer=TokenSigner.from_file(settings.jwt_signing_key_file),
        key_provider=key_provider_for(settings),
        allowed_origins=settings.cors_origins,
        file_store=LocalFileStore(settings.data_dir),
        upload_max_bytes=settings.upload_max_mb * 1024 * 1024,
    )
    return build_app(default_checks(settings), ctx)
