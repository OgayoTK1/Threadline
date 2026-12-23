"""Secret and volume boundaries in compose.yaml (P0-02; TAD section 11, AD-12).

Reads the fully resolved configuration from ``docker compose config`` so YAML anchors
and merges are applied exactly as Docker applies them.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHON_SERVICES = {"migrate", "api", "worker-runs", "worker-ai", "beat"}
MASTER_KEY = "threadline_kek"


@pytest.fixture(scope="module")
def services() -> dict[str, Any]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI not installed")
    result = subprocess.run(
        [docker, "compose", "config", "--format", "json", "--no-interpolate"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    services: dict[str, Any] = json.loads(result.stdout)["services"]
    return services


def _secrets(service: dict[str, Any]) -> set[str]:
    return {secret["source"] for secret in service.get("secrets", [])}


def test_every_python_service_exists(services: dict[str, Any]) -> None:
    assert services.keys() >= PYTHON_SERVICES
    assert {"postgres", "redis"} <= services.keys()


def test_only_api_and_worker_runs_receive_the_master_key(services: dict[str, Any]) -> None:
    holders = {name for name, svc in services.items() if MASTER_KEY in _secrets(svc)}
    assert holders == {"api", "worker-runs"}


def test_worker_ai_gets_only_its_own_database_role(services: dict[str, Any]) -> None:
    assert _secrets(services["worker-ai"]) == {"meta_dsn_ai"}


def test_worker_ai_does_not_mount_the_data_volume(services: dict[str, Any]) -> None:
    targets = {volume["target"] for volume in services["worker-ai"].get("volumes", [])}
    assert "/data" not in targets


def test_worker_ai_loads_only_the_ai_handlers(services: dict[str, Any]) -> None:
    command = services["worker-ai"]["command"]
    assert "--queues=ai" in command
    assert "--include=threadline.tasks.ai_tasks" in command


def test_no_secret_is_passed_as_an_environment_value(services: dict[str, Any]) -> None:
    for name, service in services.items():
        for key, value in (service.get("environment") or {}).items():
            assert not key.endswith(("PASSWORD", "_KEY", "_DSN")), f"{name}: {key}"
            assert "postgresql://" not in str(value), f"{name}: {key}"
