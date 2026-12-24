"""Shared types, enums and reserved names (Core Data Contracts sections 1 and 10)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final

from pydantic import AfterValidator, Field, StringConstraints

from threadline.contracts.base import require_utc, require_uuid7

Id = Annotated[str, AfterValidator(require_uuid7)]
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,62}$")]
Utc = Annotated[datetime, AfterValidator(require_utc)]
Probability = Annotated[float, Field(ge=0.0, le=1.0)]

# Used by TransformStep.params and QuarantineRecord.payload; not defined in the document.
JsonScalar = str | int | float | bool | None


class FieldType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    DECIMAL = "decimal"
    BOOLEAN = "boolean"
    DATE = "date"
    TIMESTAMP = "timestamp"
    JSON = "json"
    UNKNOWN = "unknown"


class Cardinality(StrEnum):
    ONE_TO_ONE = "1:1"
    MANY_TO_ONE = "n:1"
    ONE_TO_MANY = "1:n"


class Origin(StrEnum):
    AI = "ai"
    BASELINE = "baseline"
    USER = "user"


class SourceKind(StrEnum):
    CSV = "csv"
    EXCEL = "excel"
    POSTGRES = "postgres"
    SHOPIFY = "shopify"


# Columns Threadline writes itself. No mapping may target them.
RESERVED_COLUMNS: Final = frozenset(
    {
        "source_instance_id",
        "source_system",
        "_run_id",
        "_extracted_at",
        "_last_seen_run_id",
        "_last_seen_at",
    }
)


class ErrorCode(StrEnum):
    """The error code catalogue (Contracts section 10, including the Execution additions).

    Codes are never renamed or reused; new codes may be added (Contracts section 11).
    """

    VALIDATION_ERROR = "validation_error"
    NOT_FOUND = "not_found"
    FORBIDDEN = "forbidden"
    REVISION_CONFLICT = "revision_conflict"
    AUTH_FAILED = "auth_failed"
    CONNECTION_REFUSED = "connection_refused"
    SOURCE_AUTH_FAILED = "source_auth_failed"
    RATE_LIMITED = "rate_limited"
    SOURCE_TIMEOUT = "source_timeout"
    CURSOR_EXPIRED = "cursor_expired"
    CONFIG_INVALID = "config_invalid"
    KEY_NOT_UNIQUE = "key_not_unique"
    KEY_CONSTRAINT_MISSING = "key_constraint_missing"
    CONFIG_NEEDS_REAPPROVAL = "config_needs_reapproval"
    SCHEMA_DRIFT = "schema_drift"
    DESTINATION_UNAVAILABLE = "destination_unavailable"
    CHECKPOINT_UNAVAILABLE = "checkpoint_unavailable"
    ERROR_RATE_EXCEEDED = "error_rate_exceeded"
    PENDING_RESUME = "pending_resume"
    RUN_LOCKED = "run_locked"
    LLM_UNAVAILABLE = "llm_unavailable"
    PROMPT_GUARD_BLOCKED = "prompt_guard_blocked"
    INTERNAL_ERROR = "internal_error"
    WORKER_LOST = "worker_lost"
    SCHEDULE_MISSED = "schedule_missed"
    CANCELLED_BY_USER = "cancelled_by_user"
    UPLOAD_TOO_LARGE = "upload_too_large"
    # Added in P1-04: sign-up's "409 email taken" (Contracts section 12) had no code.
    EMAIL_TAKEN = "email_taken"
