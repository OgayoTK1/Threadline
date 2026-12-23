"""Alembic environment: online migrations only, as threadline_migrator."""

from __future__ import annotations

from alembic import context
from sqlalchemy import create_engine, pool

from threadline.core.logging import configure_logging
from threadline.core.settings import get_settings


def sqlalchemy_url(libpq_dsn: str) -> str:
    """Select the psycopg 3 driver for a ``postgresql://`` libpq URI."""
    scheme, sep, rest = libpq_dsn.partition("://")
    if not sep or scheme not in {"postgresql", "postgres"}:
        raise ValueError("metadata DSN must be a postgresql:// URI")
    return f"postgresql+psycopg://{rest}"


def run_migrations_online() -> None:
    configure_logging(service="migrate", level=get_settings().log_level)
    engine = create_engine(sqlalchemy_url(get_settings().meta_dsn()), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise RuntimeError("offline (SQL script) migrations are not supported")
run_migrations_online()
