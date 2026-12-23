"""Real PostgreSQL for integration tests (TAD section 11: no mocking PostgreSQL).

Docker must be available. There is no silent skip: if Docker is missing, these tests
fail, so CI can never pass without having run them.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from testcontainers.community.postgres import PostgresContainer

POSTGRES_IMAGE = "postgres:16"  # same major version as compose.yaml and the PRD benchmark


@pytest.fixture(scope="session")
def postgres() -> Iterator[PostgresContainer]:
    with PostgresContainer(POSTGRES_IMAGE, driver=None) as container:
        yield container


@pytest.fixture(scope="session")
def postgres_dsn(postgres: PostgresContainer) -> str:
    """libpq URI (``postgresql://...``), the format the secret files hold."""
    dsn: str = postgres.get_connection_url()
    return dsn
