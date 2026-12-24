"""The integration configuration, schema_version 2 (Core Data Contracts section 5).

The cross-field rules of section 5 are model validators on IntegrationConfig, with two
exceptions that need data this package cannot hold:

* "every source_paths entry exists in the source schema" needs the approved schema:
  :func:`check_against_source_schema`;
* "every TransformStep names a registered function at the given version, and its params
  validate" needs the transform registry (``threadline.transforms``, P1-10), which the
  config service checks at approval.

"payload_mode = FULL needs an admin" and the retention ceiling are checked by the config
service, as section 5 says, not by the model.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import (
    RESERVED_COLUMNS,
    Cardinality,
    FieldType,
    Id,
    JsonScalar,
    Origin,
    Probability,
    Slug,
    SourceKind,
)
from threadline.contracts.source import SourceSchema

KEY_PREFIX = "source_instance_id"


class DestinationRef(Contract):
    connection_ref: Id
    schema_name: str = "public"


class SourceRef(Contract):
    connection_ref: Id
    source_instance_id: Slug  # immutable, user-set
    source_system: SourceKind  # lineage and reporting only


class TransformStep(Contract):
    fn: str  # registered function name (section 6)
    version: int = Field(ge=1)  # pinned at approval; never resolved to "latest"
    # validated against that function version's params model
    params: dict[str, JsonScalar] = Field(default_factory=dict)


def check_cardinality_shape(
    cardinality: Cardinality, source_paths: tuple[str, ...], target_columns: tuple[str, ...]
) -> None:
    """n:1 has 2+ source_paths; 1:n has 2+ target_columns; 1:1 has exactly one of each."""
    sources, targets = len(source_paths), len(target_columns)
    ok = {
        Cardinality.ONE_TO_ONE: sources == 1 and targets == 1,
        Cardinality.MANY_TO_ONE: sources >= 2 and targets == 1,
        Cardinality.ONE_TO_MANY: sources == 1 and targets >= 2,
    }[cardinality]
    if not ok:
        raise ValueError(
            f"cardinality {cardinality.value} does not match "
            f"{sources} source path(s) and {targets} target column(s)"
        )


class FieldMapping(Contract):
    source_paths: tuple[str, ...]  # 1 for 1:1 and 1:n, 2+ for n:1
    target_columns: tuple[str, ...]  # 2+ for 1:n, else 1
    cardinality: Cardinality
    transform: tuple[TransformStep, ...] = ()
    origin: Origin
    confidence: Probability | None = None  # calibrated; None for user mappings
    recommendation_id: Id | None = None  # links to the AI trace

    @model_validator(mode="after")
    def _shape(self) -> Self:
        check_cardinality_shape(self.cardinality, self.source_paths, self.target_columns)
        return self


class ParentLink(Contract):
    stream_id: Slug
    inherit: tuple[tuple[str, str], ...]  # (parent_column, child_column) pairs


class ForeignKey(Contract):
    columns: tuple[str, ...]
    references_table: str
    references_columns: tuple[str, ...]

    @model_validator(mode="after")
    def _same_width(self) -> Self:
        if len(self.columns) != len(self.references_columns):
            raise ValueError("a foreign key needs as many columns as it references")
        return self


class TargetColumn(Contract):
    name: str
    field_type: FieldType
    nullable: bool
    max_length: int | None = Field(default=None, ge=1)  # string only
    precision: int | None = Field(default=None, ge=1)  # decimal only
    scale: int | None = Field(default=None, ge=0)  # decimal only

    @model_validator(mode="after")
    def _type_options(self) -> Self:
        if self.max_length is not None and self.field_type is not FieldType.STRING:
            raise ValueError("max_length applies to string columns only")
        if (self.precision, self.scale) != (
            None,
            None,
        ) and self.field_type is not FieldType.DECIMAL:
            raise ValueError("precision and scale apply to decimal columns only")
        if self.precision is not None and self.scale is not None and self.scale > self.precision:
            raise ValueError("scale cannot exceed precision")
        return self


class StreamConfig(Contract):
    stream_id: Slug
    source_path: str
    destination_table: str
    columns: tuple[TargetColumn, ...]  # mapped columns only; system columns are added automatically
    upsert_key: tuple[str, ...]  # must start with "source_instance_id"
    parent: ParentLink | None = None
    foreign_keys: tuple[ForeignKey, ...] = ()
    required: tuple[str, ...] = ()
    mappings: tuple[FieldMapping, ...]


class OnInvalid(StrEnum):
    QUARANTINE = "quarantine"
    STOP = "stop"


class PayloadMode(StrEnum):
    REDACTED = "redacted"  # default: sensitive fields replaced by "[redacted]"
    KEY_ONLY = "key_only"  # only the record key and failing column names
    FULL = "full"  # whole row; requires an explicit admin choice


class QuarantinePolicy(Contract):
    payload_mode: PayloadMode = PayloadMode.REDACTED
    retention_days: int = Field(180, ge=1, le=365)


class ValidationPolicy(Contract):
    on_invalid: OnInvalid = OnInvalid.QUARANTINE
    on_orphan: OnInvalid = OnInvalid.QUARANTINE
    max_error_rate: Probability = 0.05  # run blocks above this share of invalid rows
    quarantine: QuarantinePolicy = QuarantinePolicy()


# ---------------------------------------------------------------- cron


_CRON_FIELDS: tuple[tuple[str, int, int, dict[str, int]], ...] = (
    ("minute", 0, 59, {}),
    ("hour", 0, 23, {}),
    ("day of month", 1, 31, {}),
    (
        "month",
        1,
        12,
        {
            m: i
            for i, m in enumerate(
                (
                    "jan",
                    "feb",
                    "mar",
                    "apr",
                    "may",
                    "jun",
                    "jul",
                    "aug",
                    "sep",
                    "oct",
                    "nov",
                    "dec",
                ),
                start=1,
            )
        },
    ),
    (
        "day of week",
        0,
        7,
        {d: i for i, d in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))},
    ),
)
_CRON_ITEM = re.compile(r"^(?P<range>\*|[0-9a-z]+(?:-[0-9a-z]+)?)(?:/(?P<step>[0-9]+))?$")


def _cron_value(token: str, low: int, high: int, names: dict[str, int]) -> int:
    value = names[token] if token in names else int(token) if token.isdigit() else None
    if value is None or not low <= value <= high:
        raise ValueError(token)
    return value


def validate_cron(expression: str) -> str:
    """A standard 5-field cron expression: numbers, names, ``*``, ranges, lists, steps."""
    parts = expression.lower().split()
    if len(parts) != len(_CRON_FIELDS):
        raise ValueError("cron needs exactly 5 fields: minute hour day-of-month month day-of-week")
    for part, (label, low, high, names) in zip(parts, _CRON_FIELDS, strict=True):
        for item in part.split(","):
            match = _CRON_ITEM.match(item)
            try:
                if match is None:
                    raise ValueError(item)
                if match["step"] is not None and int(match["step"]) < 1:
                    raise ValueError(item)
                if match["range"] != "*":
                    bounds = [_cron_value(t, low, high, names) for t in match["range"].split("-")]
                    if len(bounds) == 2 and bounds[0] > bounds[1]:
                        raise ValueError(item)
            except ValueError:
                raise ValueError(f"invalid {label} field in cron: {part!r}") from None
    return expression


class Schedule(Contract):
    cron: str  # 5-field cron, validated
    timezone: str = "UTC"  # IANA name

    @field_validator("cron")
    @classmethod
    def _cron(cls, value: str) -> str:
        return validate_cron(value)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("timezone must be an IANA name, e.g. Africa/Nairobi") from None
        return value


# ---------------------------------------------------------------- the configuration


def _repeats(values: list[str]) -> list[str]:
    return sorted({v for v in values if values.count(v) > 1})


class IntegrationConfig(Contract):
    schema_version: Literal[2]
    config_id: Id
    pipeline_id: Id
    version: int = Field(ge=1)
    source: SourceRef
    destination: DestinationRef
    streams: tuple[StreamConfig, ...]  # parents before children
    validation: ValidationPolicy = ValidationPolicy()
    schedule: Schedule | None = None
    batch_size: int = Field(5000, ge=100, le=50_000)

    @model_validator(mode="after")
    def _cross_field_rules(self) -> Self:
        stream_ids = [s.stream_id for s in self.streams]
        if repeats := _repeats(stream_ids):
            raise ValueError(f"stream_id values repeat: {repeats}")
        tables = [s.destination_table for s in self.streams]
        if repeats := _repeats(tables):
            raise ValueError(f"destination_table written by more than one stream: {repeats}")

        earlier_streams: dict[str, StreamConfig] = {}
        for stream in self.streams:
            _check_stream(stream, earlier_streams)
            earlier_streams[stream.stream_id] = stream
        return self


def _check_stream(stream: StreamConfig, earlier: dict[str, StreamConfig]) -> None:
    where = f"stream {stream.stream_id}"
    column_names = [c.name for c in stream.columns]
    if repeats := _repeats(column_names):
        raise ValueError(f"{where}: columns repeat: {repeats}")

    targets = [t for m in stream.mappings for t in m.target_columns]
    reserved = sorted((set(column_names) | set(targets)) & RESERVED_COLUMNS)
    if reserved:
        raise ValueError(
            f"{where}: system columns cannot be columns or mapping targets: {reserved}"
        )
    if repeats := _repeats(targets):
        raise ValueError(f"{where}: target column written by two mappings: {repeats}")
    unknown_targets = sorted(set(targets) - set(column_names))
    if unknown_targets:
        raise ValueError(f"{where}: mapping targets are not columns: {unknown_targets}")

    inherited: set[str] = set()
    if stream.parent is not None:
        if stream.parent.stream_id not in earlier:
            raise ValueError(f"{where}: parent {stream.parent.stream_id} is not an earlier stream")
        inherited = {child for _, child in stream.parent.inherit}
        outside_key = sorted(inherited - set(stream.upsert_key))
        if outside_key:
            raise ValueError(f"{where}: inherited columns must be in upsert_key: {outside_key}")

    if not stream.upsert_key or stream.upsert_key[0] != KEY_PREFIX:
        raise ValueError(f"{where}: upsert_key must start with {KEY_PREFIX}")
    unknown_key = sorted(set(stream.upsert_key[1:]) - set(column_names) - inherited)
    if unknown_key:
        raise ValueError(f"{where}: upsert_key columns are not columns or inherited: {unknown_key}")

    unmapped_required = sorted(set(stream.required) - set(targets) - RESERVED_COLUMNS)
    if unmapped_required:
        raise ValueError(f"{where}: required columns are not mapped: {unmapped_required}")

    earlier_tables = {s.destination_table for s in earlier.values()}
    for fk in stream.foreign_keys:
        if fk.references_table not in earlier_tables:
            raise ValueError(
                f"{where}: foreign key references {fk.references_table}, "
                "which no earlier stream produces"
            )


def check_against_source_schema(config: IntegrationConfig, schema: SourceSchema) -> None:
    """Every mapping source path exists in the source schema the config is approved against."""
    if schema.source_instance_id != config.source.source_instance_id:
        raise ValueError("source schema belongs to a different source_instance_id")
    # Matched by source_path: config stream IDs name destinations ("order_items") and need
    # not equal the source's stream IDs ("orders__line_items").
    fields_by_path = {s.source_path: {f.path for f in s.fields} for s in schema.streams}
    for stream in config.streams:
        known = fields_by_path.get(stream.source_path)
        if known is None:
            raise ValueError(
                f"stream {stream.stream_id}: {stream.source_path} is not in the schema"
            )
        missing = sorted({p for m in stream.mappings for p in m.source_paths} - known)
        if missing:
            raise ValueError(f"stream {stream.stream_id}: source paths not in schema: {missing}")
