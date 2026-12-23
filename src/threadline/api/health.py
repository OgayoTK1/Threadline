"""Liveness and readiness endpoints (Core Data Contracts section 12, Operations section 3).

``/health`` says the process is up. ``/ready`` says the metadata database and Redis both
answer within 2 seconds. Failures report only which dependency failed, never an
exception message, host name or connection string.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping

import psycopg
import redis.asyncio as aioredis
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from threadline.core.settings import Settings

READY_TIMEOUT_S = 2.0  # Operations section 3

Check = Callable[[], Awaitable[None]]

router = APIRouter(tags=["health"])


def default_checks(settings: Settings) -> Mapping[str, Check]:
    async def metadata_db() -> None:
        conn = await psycopg.AsyncConnection.connect(
            settings.meta_dsn(), connect_timeout=int(READY_TIMEOUT_S), autocommit=True
        )
        try:
            await conn.execute("SELECT 1")
        finally:
            await conn.close()

    async def redis_broker() -> None:
        client = aioredis.from_url(settings.redis_url, socket_connect_timeout=READY_TIMEOUT_S)
        try:
            await client.ping()
        finally:
            await client.aclose()

    return {"metadata_db": metadata_db, "redis": redis_broker}


async def _passes(check: Check) -> bool:
    try:
        await asyncio.wait_for(check(), timeout=READY_TIMEOUT_S)
    except Exception:  # any failure, including a timeout, means "not ready"
        return False
    return True


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
async def ready(request: Request) -> JSONResponse:
    checks: Mapping[str, Check] = request.app.state.ready_checks
    results = await asyncio.gather(*(_passes(check) for check in checks.values()))
    outcome = dict(zip(checks.keys(), results, strict=True))
    ok = all(results)
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ready" if ok else "not_ready", "checks": outcome},
    )
