"""core.ids and core.time (P0-04; TAD section 1 conventions, Contracts section 1)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from threadline.core import ids, time


def test_new_id_is_a_canonical_uuid7() -> None:
    value = ids.new_id()
    parsed = uuid.UUID(value)
    assert parsed.version == 7
    assert parsed.variant == uuid.RFC_4122
    assert value == str(parsed)  # lowercase, hyphenated


def test_ids_sort_in_creation_order_even_within_one_millisecond() -> None:
    values = [ids.new_id() for _ in range(5000)]
    assert values == sorted(values)
    assert len(set(values)) == len(values)


def test_id_timestamp_is_the_creation_time() -> None:
    before = time.utc_now()
    value = ids.new_id()
    after = time.utc_now()
    created = ids.uuid7_time(value)
    assert before - timedelta(milliseconds=1) <= created <= after + timedelta(milliseconds=1)


@pytest.mark.parametrize(
    "value", ["not-a-uuid", str(uuid.uuid4()), "", "0190f5e2-7c4b-7000-8000-00000000000"]
)
def test_is_uuid7_rejects_other_values(value: str) -> None:
    assert not ids.is_uuid7(value)


def test_utc_now_is_aware_utc() -> None:
    now = time.utc_now()
    assert now.tzinfo is UTC


def test_require_utc_rejects_naive_and_converts_offsets() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        time.require_utc(datetime(2027, 1, 1))  # naive on purpose
    nairobi = timezone(timedelta(hours=3))
    converted = time.require_utc(datetime(2027, 1, 1, 12, tzinfo=nairobi))
    assert converted == datetime(2027, 1, 1, 9, tzinfo=UTC)
    assert converted.tzinfo is UTC


def test_iso_z_uses_the_z_suffix() -> None:
    value = datetime(2027, 2, 10, 9, 14, 0, 123456, tzinfo=UTC)
    assert time.to_iso_z(value) == "2027-02-10T09:14:00.123456Z"
    assert time.to_iso_z(value.replace(microsecond=0)) == "2027-02-10T09:14:00Z"
