"""Extraction windows, checkpoints and record batches (Core Data Contracts section 3)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Annotated, Any, Literal, Self

from pydantic import Field, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import Id, Slug, Utc

if TYPE_CHECKING:
    import pyarrow as pa

# ---------------------------------------------------------------- windows


class FileSnapshotWindow(Contract):
    kind: Literal["file_snapshot"] = "file_snapshot"
    window_id: Id
    window_end: Utc
    file_uri: str  # copy in run storage
    file_sha256: str
    resumable: Literal[True] = True


class WatermarkWindow(Contract):
    kind: Literal["watermark"] = "watermark"
    window_id: Id
    window_end: Utc  # rows with watermark_column <= window_end
    watermark_column: str  # e.g. "updated_at"
    order_by: tuple[str, ...]  # full pagination order, e.g. ("updated_at", "id")
    resumable: Literal[True] = True


class FullScanWindow(Contract):
    kind: Literal["full_scan"] = "full_scan"
    window_id: Id
    window_end: Utc  # recorded for lineage only
    order_by: tuple[str, ...]  # primary key columns
    resumable: Literal[False] = False  # a failed run restarts from the beginning


class ApiCursorWindow(Contract):
    kind: Literal["api_cursor"] = "api_cursor"
    window_id: Id
    window_end: Utc  # API filter updated_at <= window_end
    api_version: str  # e.g. Shopify "2026-10"
    query_name: str  # e.g. "orders"
    resumable: Literal[True] = True  # until the cursor expires


ExtractionWindow = Annotated[
    FileSnapshotWindow | WatermarkWindow | FullScanWindow | ApiCursorWindow,
    Field(discriminator="kind"),
]

# ---------------------------------------------------------------- checkpoints


class FilePosition(Contract):
    kind: Literal["file"] = "file"
    row_offset: int = Field(ge=0)


class KeysetPosition(Contract):
    kind: Literal["keyset"] = "keyset"
    order_by: tuple[str, ...]  # must equal the window's order_by
    last_values: tuple[str, ...]  # one value per order_by column, as text

    @model_validator(mode="after")
    def _one_value_per_column(self) -> Self:
        if len(self.last_values) != len(self.order_by):
            raise ValueError("last_values needs exactly one value per order_by column")
        return self


class CursorPosition(Contract):
    kind: Literal["cursor"] = "cursor"
    cursor: str
    last_updated_at: Utc
    obtained_at: Utc  # to judge expiry


Position = Annotated[FilePosition | KeysetPosition | CursorPosition, Field(discriminator="kind")]


class Checkpoint(Contract):
    run_id: Id
    attempt: int = Field(ge=1)  # the attempt that committed this checkpoint
    stream_id: Slug
    batch_no: int = Field(ge=1)  # 1-based, per stream, continues across attempts
    window_id: Id
    position: Position
    parent_batch_no: int | None = None  # child streams only


_POSITION_FOR_WINDOW: dict[str, str] = {
    "file_snapshot": "file",
    "watermark": "keyset",
    "full_scan": "keyset",
    "api_cursor": "cursor",
}


def check_position_for_window(checkpoint: Checkpoint, window: ExtractionWindow) -> None:
    """The checkpoint/window consistency rules of Contracts section 3.

    A Checkpoint stores only the window's ``window_id``, so this cannot be a model
    validator; the engine calls it whenever it pairs a checkpoint with a window.
    """
    if checkpoint.window_id != window.window_id:
        raise ValueError("checkpoint belongs to a different window")
    expected = _POSITION_FOR_WINDOW[window.kind]
    if checkpoint.position.kind != expected:
        raise ValueError(
            f"a {window.kind} window needs a {expected} position, not {checkpoint.position.kind}"
        )
    if (
        isinstance(checkpoint.position, KeysetPosition)
        and isinstance(window, WatermarkWindow | FullScanWindow)
        and checkpoint.position.order_by != window.order_by
    ):
        raise ValueError("keyset order_by must equal the window's order_by")


# ---------------------------------------------------------------- record batches


class ChildStatus(StrEnum):
    COMPLETE = "complete"  # every child page fetched; the collection may be empty
    INCOMPLETE = "incomplete"  # a child page failed, timed out or was cut short
    UNVERIFIABLE = "unverifiable"  # the source gives no way to know the collection is whole
    NOT_APPLICABLE = "not_applicable"  # the stream has no child streams


@dataclass(frozen=True)
class RecordBatch:
    """One batch from ``Connector.read_batches()``. Not Pydantic: it carries Arrow data,
    never crosses the API and is never stored; only its checkpoint is persisted."""

    stream_id: str
    batch_no: int
    table: pa.Table  # columns = SourceField paths
    children: Mapping[str, pa.Table]  # child stream_id -> rows for this parent batch
    # child stream_id -> ChildStatus per parent row. Any: the stubs' index and value type
    # parameters (Int8Type, StringType) exist only in the stubs, not at runtime.
    child_status: Mapping[str, pa.DictionaryArray[Any, Any]]
    child_counts: Mapping[str, pa.Int32Array]  # child stream_id -> children fetched per row
    checkpoint: Checkpoint  # position after this batch
    source_row_count: int
