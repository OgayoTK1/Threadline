"""Database URL helpers shared by the API, the workers and Alembic."""

from __future__ import annotations


def sqlalchemy_url(libpq_dsn: str) -> str:
    """Select the psycopg 3 driver for a ``postgresql://`` libpq URI.

    The same URL serves sync engines and ``create_async_engine``.
    """
    scheme, sep, rest = libpq_dsn.partition("://")
    if not sep or scheme not in {"postgresql", "postgres"}:
        raise ValueError("metadata DSN must be a postgresql:// URI")
    return f"postgresql+psycopg://{rest}"
