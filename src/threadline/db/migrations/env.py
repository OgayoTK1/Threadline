"""Alembic environment: online migrations only, as threadline_migrator.

The ``migrate`` service connects with the DSN in ``TL_META_DSN_FILE``. Tests pass an open
connection instead, through ``config.attributes["connection"]`` (Alembic's documented
hook), so they can migrate a throwaway database without touching process settings.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import Connection, create_engine, pool

from threadline.core.logging import configure_logging
from threadline.core.settings import get_settings


def sqlalchemy_url(libpq_dsn: str) -> str:
    """Select the psycopg 3 driver for a ``postgresql://`` libpq URI."""
    scheme, sep, rest = libpq_dsn.partition("://")
    if not sep or scheme not in {"postgresql", "postgres"}:
        raise ValueError("metadata DSN must be a postgresql:// URI")
    return f"postgresql+psycopg://{rest}"


def _migrate(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=None)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    supplied = context.config.attributes.get("connection")
    if isinstance(supplied, Connection):
        _migrate(supplied)
        return
    settings = get_settings()
    configure_logging(service="migrate", level=settings.log_level)
    engine = create_engine(sqlalchemy_url(settings.meta_dsn()), poolclass=pool.NullPool)
    with engine.connect() as connection:
        _migrate(connection)


if context.is_offline_mode():
    raise RuntimeError("offline (SQL script) migrations are not supported")
run_migrations_online()
