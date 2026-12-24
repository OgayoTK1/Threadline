"""Real PostgreSQL for integration tests (TAD section 11: no mocking PostgreSQL).

Docker must be available. There is no silent skip: if Docker is missing, these tests
fail, so CI can never pass without having run them.
"""

from __future__ import annotations

import secrets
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


#  metadata database (P1-02)

META_ROLES = ("threadline_api", "threadline_runner", "threadline_ai", "threadline_jobs")
MIGRATOR = "threadline_migrator"
ROLE_PASSWORD = secrets.token_urlsafe(24)  # random per test session; never written in code


def role_dsn(postgres_dsn: str, role: str, database: str) -> str:
    scheme, rest = postgres_dsn.split("://", 1)
    location = rest.split("@", 1)[1].rsplit("/", 1)[0]
    return f"{scheme}://{role}:{ROLE_PASSWORD}@{location}/{database}"


@pytest.fixture(scope="session")
def metadata_roles(postgres_dsn: str) -> None:
    """The login roles deploy/postgres/initdb/10-roles.sh creates (Database Design s10)."""
    import psycopg
    from psycopg import sql

    with psycopg.connect(postgres_dsn, autocommit=True) as conn:
        for role in (MIGRATOR, *META_ROLES):
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            if exists is None:
                conn.execute(
                    sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(role), sql.Literal(ROLE_PASSWORD)
                    )
                )


@pytest.fixture
def empty_meta_database(postgres_dsn: str, metadata_roles: None) -> str:
    """A new, empty metadata database owned by the migrator; returns its name."""
    import psycopg
    from psycopg import sql

    from threadline.core.ids import new_id

    name = f"meta_{new_id().replace('-', '')[:20]}"
    with psycopg.connect(postgres_dsn, autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(MIGRATOR)
            )
        )
        conn.execute(
            sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name))
        )
        conn.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(name), sql.SQL(", ").join(map(sql.Identifier, META_ROLES))
            )
        )
    return name


def run_alembic(postgres_dsn: str, database: str, target: str, *, downgrade: bool = False) -> None:
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, pool

    # env.py runs migrations when imported, so its sqlalchemy_url() cannot be reused here.
    url = role_dsn(postgres_dsn, MIGRATOR, database).replace(
        "postgresql://", "postgresql+psycopg://", 1
    )
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        (command.downgrade if downgrade else command.upgrade)(config, target)
    engine.dispose()


@pytest.fixture
def meta(postgres_dsn: str, empty_meta_database: str) -> dict[str, str]:
    """A metadata database migrated to head; returns a DSN per role."""
    run_alembic(postgres_dsn, empty_meta_database, "head")
    roles = (MIGRATOR, *META_ROLES)
    return {role: role_dsn(postgres_dsn, role, empty_meta_database) for role in roles}
