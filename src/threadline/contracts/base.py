"""Base model and shared validators (Core Data Contracts section 1)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class Contract(BaseModel):
    """Every domain contract: frozen, no extra fields, tuples for collections."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


def require_uuid7(value: str) -> str:
    parsed = UUID(value.strip().lower())  # raises ValueError if malformed
    if parsed.version != 7:
        raise ValueError("ID must be UUIDv7")
    return str(parsed)  # canonical lowercase, hyphenated


def require_utc(value: datetime) -> datetime:
    """Timestamps are timezone-aware; aware values are normalised to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(UTC)
