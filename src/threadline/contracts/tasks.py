"""The durable record behind every 202 Accepted (Core Data Contracts section 9)."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Self

from pydantic import model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import ErrorCode, Id, Probability, Utc


class TaskType(StrEnum):
    PROFILE = "profile"
    RECOMMEND = "recommend"
    PREVIEW = "preview"
    KEY_CHECK = "key_check"
    RUN = "run"
    EXPLAIN = "explain"
    EXPORT = "export"
    PURGE = "purge"


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskError(Contract):
    code: ErrorCode  # from the catalogue in section 10
    detail: str
    retryable: bool


class AsyncTask(Contract):
    task_id: Id
    workspace_id: Id
    type: TaskType
    status: TaskStatus
    resource_type: Literal["connection", "draft", "run"]
    resource_id: Id
    celery_task_id: str | None = None  # reference only
    progress: Probability | None = None  # 0.0-1.0 where measurable
    result_ref: str | None = None  # e.g. "/profiles/{id}", relative to /api/v1
    error: TaskError | None = None
    created_at: Utc
    started_at: Utc | None = None
    finished_at: Utc | None = None

    @model_validator(mode="after")
    def _status_rules(self) -> Self:
        succeeded = self.status is TaskStatus.SUCCEEDED
        if (self.status is TaskStatus.FAILED) != (self.error is not None):
            raise ValueError("error is set exactly when status is failed")
        if self.result_ref is not None:
            if not succeeded:
                raise ValueError("result_ref is set only on success")
            if not self.result_ref.startswith("/"):
                raise ValueError("result_ref is a path relative to /api/v1, starting with '/'")
        if self.progress == 1.0 and not succeeded:
            raise ValueError("progress reaches 1.0 only when status is succeeded")
        return self
