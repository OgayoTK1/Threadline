"""POST /uploads: stream a CSV or Excel file to storage (Contracts s12; Execution s9).

The body is parsed as it streams, chunk by chunk, so the 500 MB limit is enforced while
streaming: the request stops at the first byte over the limit and nothing is kept.
FastAPI's UploadFile is not used, because it receives the whole body before the handler
runs. Parsing and file writes run in a worker thread, off the event loop.

The stored file is hashed with SHA-256 while it streams and written atomically (see
``core.files``). Its storage key is built from IDs; the client's filename is kept only
as a display name, reduced to its basename.
"""

from __future__ import annotations

import sys
import zipfile
from contextlib import AbstractContextManager
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Final

import anyio.to_thread
from fastapi import APIRouter, Request
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header

from threadline.api.deps import Context, Operator
from threadline.api.errors import ApiError
from threadline.api.schemas import UploadView
from threadline.contracts import ErrorCode
from threadline.core.files import (
    Check,
    FileStore,
    FileTooLarge,
    FileWriter,
    StoredFile,
    upload_key,
)
from threadline.core.ids import new_id
from threadline.core.logging import get_logger
from threadline.db import uploads as repo

router = APIRouter(tags=["uploads"])
log = get_logger(__name__)

FILE_FIELD: Final = "file"
ACCEPTED: Final = frozenset({".csv", ".xlsx"})
# Legacy and macro-enabled Excel formats are refused (Execution section 9).
REFUSED_EXCEL: Final = frozenset({".xls", ".xlsm", ".xlsb", ".xltm", ".xlam"})
MULTIPART_SLACK: Final = 1024 * 1024  # room for multipart headers around the file
MAX_FILENAME: Final = 255


class _Rejected(Exception):
    def __init__(self, path: str, message: str) -> None:
        super().__init__(message)
        self.field_error = (path, message)


def display_name(raw: str) -> str:
    """The basename of a client-supplied filename, whichever separator it used."""
    name = PurePosixPath(PureWindowsPath(raw).name).name.strip()
    if not name or name in {".", ".."}:
        raise _Rejected("$.file", "the file needs a name")
    return name[-MAX_FILENAME:]


def _check_content(extension: str) -> Check:
    def check(path: Path) -> None:
        if path.stat().st_size == 0:
            raise _Rejected("$.file", "the file is empty")
        if extension == ".xlsx":
            if not zipfile.is_zipfile(path):
                raise _Rejected("$.file", "the file is not a valid .xlsx workbook")
            with zipfile.ZipFile(path) as workbook:
                names = set(workbook.namelist())
            if "xl/workbook.xml" not in names:
                raise _Rejected("$.file", "the file is not a valid .xlsx workbook")
            if "xl/vbaProject.bin" in names:
                raise _Rejected("$.file", "macro-enabled workbooks are not accepted")

    return check


class _Receiver:
    """python-multipart callbacks for one upload request. Runs in a worker thread."""

    def __init__(self, store: FileStore, key: str, max_bytes: int) -> None:
        self._store, self._key, self._max_bytes = store, key, max_bytes
        self._field = b""
        self._value = b""
        self._headers: dict[bytes, bytes] = {}
        self._writing: AbstractContextManager[FileWriter] | None = None
        self._writer: FileWriter | None = None
        self.filename: str | None = None
        self.stored: StoredFile | None = None

    # -- headers of each part
    def on_part_begin(self) -> None:
        self._headers = {}

    def on_header_field(self, data: bytes, start: int, end: int) -> None:
        self._field += data[start:end]

    def on_header_value(self, data: bytes, start: int, end: int) -> None:
        self._value += data[start:end]

    def on_header_end(self) -> None:
        self._headers[self._field.strip().lower()] = self._value.strip()
        self._field, self._value = b"", b""

    def on_headers_finished(self) -> None:
        _, options = parse_options_header(self._headers.get(b"content-disposition", b""))
        name = options.get(b"name", b"").decode("utf-8", "replace")
        if name != FILE_FIELD:
            raise _Rejected(f"$.{name or '?'}", "unexpected form field; send only 'file'")
        if self.filename is not None:
            raise _Rejected("$.file", "send one file per upload")
        raw = options.get(b"filename")
        if raw is None:
            raise _Rejected("$.file", "must be a file")
        filename = display_name(raw.decode("utf-8", "replace"))
        extension = PurePosixPath(filename).suffix.lower()
        if extension in REFUSED_EXCEL:
            raise _Rejected("$.file", f"{extension} files are not accepted; save as .xlsx")
        if extension not in ACCEPTED:
            raise _Rejected("$.file", "only .csv and .xlsx files are accepted")
        self.filename = filename
        self._writing = self._store.writer(
            self._key, self._max_bytes, check=_check_content(extension)
        )
        self._writer = self._writing.__enter__()

    # -- the file's bytes
    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        if self._writer is not None:
            self._writer.write(bytes(data[start:end]))

    def on_part_end(self) -> None:
        if self._writing is not None and self._writer is not None:
            writing, writer = self._writing, self._writer
            self._writing = None
            writing.__exit__(None, None, None)  # checks, then renames into place
            self.stored = StoredFile(self._key, writer.size_bytes, writer.sha256)

    def abort(self) -> None:
        """Discard a partly written file after any error."""
        if self._writing is not None:
            writing, self._writing = self._writing, None
            writing.__exit__(*sys.exc_info())


def _boundary(request: Request) -> bytes:
    content_type, options = parse_options_header(request.headers.get("content-type", ""))
    boundary = options.get(b"boundary")
    if content_type != b"multipart/form-data" or not boundary:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "Send the file as multipart/form-data.",
            field_errors=(("$", "expected a multipart/form-data body"),),
        )
    return boundary


@router.post("/uploads", status_code=201)
async def create_upload(request: Request, ctx: Context, principal: Operator) -> UploadView:
    store = ctx.file_store
    if store is None:
        raise RuntimeError("the API has no file store configured")
    limit = ctx.upload_max_bytes
    too_large = ApiError(
        ErrorCode.UPLOAD_TOO_LARGE, f"Uploads are limited to {limit // (1024 * 1024)} MB."
    )
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit + MULTIPART_SLACK:
        raise too_large  # refused before a byte of the body is read

    upload_id = new_id()
    key = upload_key(principal.workspace_id, upload_id)
    receiver = _Receiver(store, key, limit)
    parser = MultipartParser(
        _boundary(request),
        callbacks={
            "on_part_begin": receiver.on_part_begin,
            "on_header_field": receiver.on_header_field,
            "on_header_value": receiver.on_header_value,
            "on_header_end": receiver.on_header_end,
            "on_headers_finished": receiver.on_headers_finished,
            "on_part_data": receiver.on_part_data,
            "on_part_end": receiver.on_part_end,
        },
    )
    try:
        async for chunk in request.stream():
            await anyio.to_thread.run_sync(parser.write, chunk)
        await anyio.to_thread.run_sync(parser.finalize)
    except FileTooLarge:
        receiver.abort()
        raise too_large from None
    except _Rejected as exc:
        receiver.abort()
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "The upload is not accepted.",
            field_errors=(exc.field_error,),
        ) from None
    except MultipartParseError:
        receiver.abort()
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "The upload is not a valid multipart/form-data body.",
            field_errors=(("$", "malformed multipart body"),),
        ) from None
    except BaseException:
        receiver.abort()
        raise

    if receiver.stored is None or receiver.filename is None:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "The upload is not accepted.",
            field_errors=(("$.file", "a file is required"),),
        )
    stored = receiver.stored
    try:
        async with ctx.engine.begin() as conn:
            await repo.insert_upload(
                conn,
                upload_id=upload_id,
                workspace_id=principal.workspace_id,
                filename=receiver.filename,
                storage_uri=stored.key,
                size_bytes=stored.size_bytes,
                sha256=stored.sha256,
            )
    except BaseException:
        store.delete(stored.key)  # no row, so no file either
        raise
    log.info(
        "upload_stored",
        workspace_id=principal.workspace_id,
        upload_id=upload_id,
        size_bytes=stored.size_bytes,
    )
    return UploadView(
        upload_id=upload_id,
        filename=receiver.filename,
        size_bytes=stored.size_bytes,
        sha256=stored.sha256,
    )
