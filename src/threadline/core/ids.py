"""UUIDv7 identifiers (TAD section 1: IDs are UUIDv7, so they sort by creation time).

Layout (RFC 9562 section 5.7): 48-bit Unix time in milliseconds, 4-bit version (7),
12-bit ``rand_a``, 2-bit variant (10), 62-bit ``rand_b``.

``rand_a`` doubles as a counter within one millisecond (RFC 9562 section 6.2, method 1),
so IDs created by this process are strictly increasing even when many share a millisecond.
"""

from __future__ import annotations

import secrets
import threading
import time
import uuid
from datetime import UTC, datetime

_RAND_A_MAX = 0xFFF
_lock = threading.Lock()
_last_ms = 0
_last_rand_a = 0


def _next_uuid7() -> uuid.UUID:
    global _last_ms, _last_rand_a
    with _lock:
        ms = time.time_ns() // 1_000_000
        if ms > _last_ms:
            rand_a = secrets.randbits(11)  # start in the lower half, leaving room to count up
        else:
            ms = _last_ms  # clock stood still or went back: stay monotonic
            rand_a = _last_rand_a + 1
            if rand_a > _RAND_A_MAX:
                ms += 1
                rand_a = secrets.randbits(11)
        _last_ms, _last_rand_a = ms, rand_a

    rand_b = secrets.randbits(62)
    value = (ms & 0xFFFF_FFFF_FFFF) << 80
    value |= 0x7 << 76
    value |= rand_a << 64
    value |= 0b10 << 62
    value |= rand_b
    return uuid.UUID(int=value)


def new_id() -> str:
    """A new UUIDv7 as a canonical lowercase, hyphenated string."""
    return str(_next_uuid7())


def is_uuid7(value: str) -> bool:
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.version == 7 and parsed.variant == uuid.RFC_4122 and str(parsed) == value


def uuid7_time(value: str) -> datetime:
    """The creation time encoded in a UUIDv7, in UTC with millisecond precision."""
    if not is_uuid7(value):
        raise ValueError("not a canonical UUIDv7")
    ms = uuid.UUID(value).int >> 80
    return datetime.fromtimestamp(ms / 1000, tz=UTC)
