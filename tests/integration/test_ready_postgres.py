"""/ready against a real PostgreSQL (P0-03: the suite's first real database test)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threadline.api.app import create_app
from threadline.api.health import default_checks
from threadline.core.settings import Settings

pytestmark = pytest.mark.integration


async def _redis_ok() -> None:
    return None


def _client_for(dsn: str, tmp_path: Path) -> TestClient:
    secret = tmp_path / "meta_dsn_api"
    secret.write_text(dsn + "\n", encoding="utf-8")
    checks = dict(default_checks(Settings(meta_dsn_file=secret)))
    checks["redis"] = _redis_ok  # Redis is out of scope here; only the database is real
    return TestClient(create_app(ready_checks=checks))


def test_ready_reaches_a_real_metadata_database(postgres_dsn: str, tmp_path: Path) -> None:
    response = _client_for(postgres_dsn, tmp_path).get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json()["checks"]["metadata_db"] is True


def test_ready_reports_a_rejected_login_without_leaking_it(
    postgres_dsn: str, tmp_path: Path
) -> None:
    scheme, rest = postgres_dsn.split("://", 1)
    user_and_password, location = rest.split("@", 1)
    user = user_and_password.split(":", 1)[0]
    wrong = f"{scheme}://{user}:wrong-password-1234@{location}"

    response = _client_for(wrong, tmp_path).get("/api/v1/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["metadata_db"] is False
    assert "wrong-password-1234" not in response.text
    assert user not in response.text
