"""Profiles, AI-safe field metadata and drift reports (Core Data Contracts section 4)."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Self

from pydantic import Field, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import FieldType, Id, Probability, Slug, Utc


class PiiKind(StrEnum):
    EMAIL = "email"
    PHONE = "phone"
    NAME = "name"
    ADDRESS = "address"
    NATIONAL_ID = "national_id"


class ColumnProfile(Contract):
    """Internal only: holds real minimum and maximum values, which never leave Threadline."""

    stream_id: Slug
    path: str
    field_type: FieldType
    row_count: int
    null_count: int
    distinct_count: int  # approximate above 100,000 rows
    min_length: int | None
    max_length: int | None
    min_value: str | None  # real value: never leaves Threadline
    max_value: str | None  # real value: never leaves Threadline
    format_pattern: str | None  # e.g. "YYYY-MM-DD", "+2547########"
    pii_kind: PiiKind | None
    user_marked_sensitive: bool = False
    candidate_key: bool  # unique and non-null in the profiled rows


class SourceProfile(Contract):
    profile_id: Id
    source_instance_id: Slug
    schema_hash: str
    columns: tuple[ColumnProfile, ...]
    sampled_rows: int
    contract_version: Literal[1] = 1
    profiled_at: Utc


MAX_SYNTHETIC_SAMPLES = 5
MAX_SAMPLE_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 500


class FieldMetadata(Contract):
    """The only data the AI layer ever receives. Built only by profiling.to_metadata()."""

    stream_id: Slug
    path: str
    field_type: FieldType
    description: str | None = Field(max_length=MAX_DESCRIPTION_LENGTH)
    sensitive: bool  # pii_kind set, or user_marked_sensitive
    # The fields below are None when sensitive is True
    null_rate: Probability | None
    distinct_ratio: Probability | None  # distinct_count / row_count
    length_range: tuple[int, int] | None
    format_pattern: str | None
    synthetic_samples: tuple[str, ...] = Field(default=(), max_length=MAX_SYNTHETIC_SAMPLES)

    @model_validator(mode="after")
    def _minimised(self) -> Self:
        if self.sensitive:
            carried = [
                name
                for name in ("null_rate", "distinct_ratio", "length_range", "format_pattern")
                if getattr(self, name) is not None
            ]
            if carried or self.synthetic_samples:
                raise ValueError(
                    "a sensitive field carries only its name and type; also set: "
                    + ", ".join(carried + (["synthetic_samples"] if self.synthetic_samples else []))
                )
        if self.length_range is not None:
            low, high = self.length_range
            if not 0 <= low <= high:
                raise ValueError("length_range needs 0 <= min <= max")
        if self.synthetic_samples and self.format_pattern is None:
            raise ValueError("synthetic_samples are generated from format_pattern, which is unset")
        if any(len(sample) > MAX_SAMPLE_LENGTH for sample in self.synthetic_samples):
            raise ValueError(f"each synthetic sample is at most {MAX_SAMPLE_LENGTH} characters")
        return self


class DriftChange(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    RETYPED = "retyped"
    NULLABILITY = "nullability"


class DriftItem(Contract):
    stream_id: Slug
    path: str
    change: DriftChange
    before: str | None
    after: str | None
    breaking: bool  # True if a mapped or required field is affected


class DriftReport(Contract):
    source_instance_id: Slug
    expected_hash: str
    actual_hash: str
    items: tuple[DriftItem, ...]
    blocks_run: bool  # True if any item is breaking

    @model_validator(mode="after")
    def _blocks_when_breaking(self) -> Self:
        if self.blocks_run != any(item.breaking for item in self.items):
            raise ValueError("blocks_run must be True exactly when an item is breaking")
        return self
