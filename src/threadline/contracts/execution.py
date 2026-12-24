"""What a run did (Core Data Contracts section 8, with the Execution Specification
section 12 additions)."""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, JsonValue, model_validator

from threadline.contracts.ai import FailureExplanation
from threadline.contracts.base import Contract
from threadline.contracts.common import ErrorCode, Id, Slug, Utc
from threadline.contracts.configuration import PayloadMode
from threadline.contracts.extraction import Checkpoint, ExtractionWindow
from threadline.contracts.profiling import DriftReport


class RunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"
    ABANDONED = "abandoned"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


STATES_NEEDING_REASON = frozenset({RunState.BLOCKED, RunState.FAILED, RunState.SKIPPED})


class Trigger(StrEnum):
    MANUAL = "manual"
    SCHEDULE = "schedule"  # a resume is a new attempt, not a new trigger


class RunRecord(Contract):
    run_id: Id
    workspace_id: Id
    pipeline_id: Id
    config_version_id: Id
    trigger: Trigger
    state: RunState
    attempt: int = Field(ge=1)  # 1 on first start; +1 per resume
    window: ExtractionWindow
    state_reason: ErrorCode | None = None  # error code from section 10
    scheduled_for: Utc | None = None  # schedule-triggered runs only
    heartbeat_at: Utc | None = None  # last sign of life from the worker
    cancel_requested_at: Utc | None = None
    created_at: Utc
    started_at: Utc | None = None
    finished_at: Utc | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.state in STATES_NEEDING_REASON and self.state_reason is None:
            raise ValueError(f"a {self.state.value} run needs a state_reason")
        if self.scheduled_for is not None and self.trigger is not Trigger.SCHEDULE:
            raise ValueError("scheduled_for is set only on schedule-triggered runs")
        return self


class BatchCheckpoint(Contract):
    """Stored form of Checkpoint; the authoritative copy lives in the destination."""

    checkpoint: Checkpoint
    rows_read: int = Field(ge=0)
    rows_written: int = Field(ge=0)
    rows_quarantined: int = Field(ge=0)
    committed_at: Utc


class Stage(StrEnum):
    EXTRACT = "extract"
    TRANSFORM = "transform"
    VALIDATE = "validate"
    QUARANTINE = "quarantine"
    LOAD = "load"
    COMMIT = "commit"


class StageMetric(Contract):
    run_id: Id
    attempt: int = Field(ge=1)
    stream_id: Slug
    batch_no: int = Field(ge=1)
    stage: Stage
    wall_ms: int = Field(ge=0)
    wait_ms: int = Field(0, ge=0)  # time blocked on the source or destination
    rows_in: int = Field(ge=0)
    rows_out: int = Field(ge=0)
    rows_failed: int = Field(0, ge=0)


class QuarantineReason(StrEnum):
    """The quarantine reason-code catalogue (Contracts section 8)."""

    REQUIRED_MISSING = "required_missing"
    TYPE_MISMATCH = "type_mismatch"
    CAST_FAILED = "cast_failed"
    DATE_PARSE_FAILED = "date_parse_failed"
    SPLIT_NO_MATCH = "split_no_match"
    UNMAPPED_VALUE = "unmapped_value"
    PHONE_INVALID = "phone_invalid"
    AMOUNT_INVALID = "amount_invalid"
    KEY_NULL = "key_null"
    KEY_DUPLICATE_IN_BATCH = "key_duplicate_in_batch"
    ORPHAN_CHILD = "orphan_child"
    CONSTRAINT_VIOLATION = "constraint_violation"


class QuarantineRecord(Contract):
    quarantine_id: Id
    run_id: Id
    attempt: int = Field(ge=1)
    stream_id: Slug
    batch_no: int = Field(ge=1)
    record_key: tuple[str, ...] | None  # upsert key values, if they could be computed
    reason_code: QuarantineReason  # first failure, from the catalogue
    additional_reasons: tuple[QuarantineReason, ...] = ()
    rule: str  # e.g. "required:order_id", "fn:parse_date@1"
    column: str | None
    payload_mode: PayloadMode  # copied from the policy at write time
    payload: dict[str, JsonValue] | None  # None in KEY_ONLY mode
    redacted_fields: tuple[str, ...] = ()
    expires_at: Utc  # created_at + retention_days
    created_at: Utc
    resolved_at: Utc | None = None

    @model_validator(mode="after")
    def _payload_policy(self) -> Self:
        key_only = self.payload_mode is PayloadMode.KEY_ONLY
        if key_only != (self.payload is None):
            raise ValueError("payload is None exactly when payload_mode is key_only")
        if self.redacted_fields and self.payload_mode is not PayloadMode.REDACTED:
            raise ValueError("redacted_fields are listed only in redacted mode")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self


class ChildCollectionSummary(Contract):
    child_stream_id: Slug
    parents_complete: int = Field(ge=0)  # child list fully fetched, including empty lists
    parents_complete_empty: int = Field(ge=0)  # subset of the above with zero children
    parents_incomplete: int = Field(ge=0)  # fetch failed or cut short
    parents_unverifiable: int = Field(ge=0)  # source gives no completeness guarantee
    stale_children: int = Field(ge=0)  # only counted for complete parents

    @model_validator(mode="after")
    def _empty_is_a_subset(self) -> Self:
        if self.parents_complete_empty > self.parents_complete:
            raise ValueError("parents_complete_empty is a subset of parents_complete")
        return self


class StreamSummary(Contract):
    stream_id: Slug
    batches: int = Field(ge=0)
    rows_read: int = Field(ge=0)
    rows_inserted: int = Field(ge=0)
    rows_updated: int = Field(ge=0)
    rows_quarantined: int = Field(ge=0)
    children: tuple[ChildCollectionSummary, ...] = ()


class RunReport(Contract):
    """Assembled on demand from the records above; never stored as a whole."""

    run: RunRecord
    streams: tuple[StreamSummary, ...]
    stage_totals_ms: dict[Stage, int]
    quarantine_by_reason: dict[QuarantineReason, int]
    drift: DriftReport | None
    explanation: FailureExplanation | None  # advisory; see section 7
