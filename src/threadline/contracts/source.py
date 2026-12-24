"""Source structure and connection checks (Core Data Contracts section 3)."""

from __future__ import annotations

from typing import Self

from pydantic import Field, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import ErrorCode, FieldType, Slug, SourceKind, Utc


class SourceField(Contract):
    path: str  # dotted path, e.g. "customer.first_name"
    native_type: str  # as the source reports it, e.g. "varchar(255)", "Money"
    field_type: FieldType  # mapped onto Threadline's types
    nullable: bool
    description: str | None = None


class SourceStream(Contract):
    stream_id: Slug  # e.g. "orders", "orders__line_items"
    source_path: str  # e.g. "$.orders[*].lineItems[*]"
    fields: tuple[SourceField, ...]
    primary_key: tuple[str, ...] = ()  # as declared by the source, if any
    parent_stream_id: Slug | None = None  # set for child streams
    supports_watermark: bool  # has a reliable updated_at

    @model_validator(mode="after")
    def _fields_and_key(self) -> Self:
        paths = [f.path for f in self.fields]
        duplicates = sorted({p for p in paths if paths.count(p) > 1})
        if duplicates:
            raise ValueError(f"field paths repeat in stream {self.stream_id}: {duplicates}")
        missing = [c for c in self.primary_key if c not in paths]
        if missing:
            raise ValueError(f"primary_key columns are not fields: {missing}")
        return self


class SourceSchema(Contract):
    source_instance_id: Slug
    source_kind: SourceKind
    streams: tuple[SourceStream, ...]
    schema_hash: str  # SHA-256 of the normalised streams; used for drift checks
    discovered_at: Utc

    @model_validator(mode="after")
    def _streams(self) -> Self:
        ids = [s.stream_id for s in self.streams]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"stream_id values repeat: {duplicates}")
        unknown = sorted(
            {s.parent_stream_id for s in self.streams if s.parent_stream_id} - set(ids)
        )
        if unknown:
            raise ValueError(f"parent_stream_id names no stream in this schema: {unknown}")
        return self


class ConnectionCheck(Contract):
    ok: bool
    latency_ms: int = Field(ge=0)
    error_code: ErrorCode | None = None  # from the error catalogue (section 10)
    detail: str | None = None  # never contains credentials
