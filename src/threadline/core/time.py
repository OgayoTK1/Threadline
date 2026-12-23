"""UTC time helpers (TAD section 1: all timestamps are UTC; Contracts section 1: ISO 8601
with a ``Z`` suffix)."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """The current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def require_utc(value: datetime) -> datetime:
    """Reject naive datetimes; convert aware ones to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


def to_iso_z(value: datetime) -> str:
    """ISO 8601 in UTC with a ``Z`` suffix, e.g. ``2027-02-10T09:14:00Z``."""
    return require_utc(value).isoformat().replace("+00:00", "Z")
