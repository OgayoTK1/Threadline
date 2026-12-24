"""/health and /ready behaviour (P0-02; Operations section 3)."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping

import pytest
from fastapi.testclient import TestClient

from threadline.api import health
from threadline.api.app import build_app
from threadline.api.health import Check


async def _ok() -> None:
    return None


LEAKED = secrets.token_hex(8)  # random per run; never written in code


async def _fails() -> None:
    raise ConnectionError(f"password={LEAKED} host=db.internal")  # must never be echoed


async def _hangs() -> None:
    await asyncio.sleep(30)


def _client(checks: Mapping[str, Check]) -> TestClient:
    return TestClient(build_app(checks))


def test_health_is_200_without_touching_dependencies() -> None:
    response = _client({"metadata_db": _fails, "redis": _fails}).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_is_200_when_every_check_passes() -> None:
    response = _client({"metadata_db": _ok, "redis": _ok}).get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"metadata_db": True, "redis": True}}


def test_ready_is_503_and_names_the_failed_check_without_details() -> None:
    response = _client({"metadata_db": _fails, "redis": _ok}).get("/api/v1/ready")
    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "checks": {"metadata_db": False, "redis": True},
    }
    assert LEAKED not in response.text
    assert "db.internal" not in response.text


def test_ready_treats_a_slow_dependency_as_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health, "READY_TIMEOUT_S", 0.05)
    response = _client({"metadata_db": _ok, "redis": _hangs}).get("/api/v1/ready")
    assert response.status_code == 503
    assert response.json()["checks"] == {"metadata_db": True, "redis": False}
