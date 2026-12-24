"""File storage behind the FileStore interface (Execution Specification section 9).

Files live under one root, the Docker volume at ``TL_DATA_DIR`` (/data), mounted in the
API and the run worker only; the AI worker has no access. Storage keys are relative POSIX
paths built by the application from IDs (:func:`upload_key`, :func:`run_copy_key`), never
from user-supplied names, and every key is checked to stay inside the root.

Writes are atomic: data goes to a hidden temporary file in the target directory, hashed
with SHA-256 while it streams, and is renamed to its final path only once complete and
accepted. A half-written or rejected file never has a final path.

The MVP uses LocalFileStore; an S3-compatible store can replace it without engine
changes.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol

from threadline.core.ids import is_uuid7

_READ_CHUNK = 1024 * 1024
_EXTENSION = re.compile(r"^[a-z0-9]{1,8}$")


class FileStoreError(RuntimeError):
    """A storage operation was refused or failed. Messages never contain file content."""


class FileTooLarge(FileStoreError):
    def __init__(self, max_bytes: int) -> None:
        super().__init__(f"file is larger than {max_bytes} bytes")
        self.max_bytes = max_bytes


@dataclass(frozen=True)
class StoredFile:
    key: str
    size_bytes: int
    sha256: str


Check = Callable[[Path], None]


def upload_key(workspace_id: str, upload_id: str) -> str:
    """``uploads/{workspace_id}/{upload_id}`` (Execution section 9)."""
    _require_ids(workspace_id, upload_id)
    return f"uploads/{workspace_id}/{upload_id}"


def run_copy_key(workspace_id: str, run_id: str, extension: str) -> str:
    """``runs/{workspace_id}/{run_id}/source.{ext}`` (Execution section 9)."""
    _require_ids(workspace_id, run_id)
    if not _EXTENSION.match(extension):
        raise ValueError("extension must be 1-8 lowercase letters or digits")
    return f"runs/{workspace_id}/{run_id}/source.{extension}"


def _require_ids(*values: str) -> None:
    if not all(is_uuid7(v) for v in values):
        raise ValueError("storage keys are built from UUIDv7 IDs only")


class FileWriter:
    """Receives the chunks of one file; counts, hashes and enforces the size limit."""

    def __init__(self, handle: BinaryIO, max_bytes: int) -> None:
        self._handle = handle
        self._max_bytes = max_bytes
        self._digest = hashlib.sha256()
        self.size_bytes = 0

    def write(self, data: bytes) -> None:
        self.size_bytes += len(data)
        if self.size_bytes > self._max_bytes:
            raise FileTooLarge(self._max_bytes)
        self._digest.update(data)
        self._handle.write(data)

    @property
    def sha256(self) -> str:
        return self._digest.hexdigest()


class FileStore(Protocol):
    def writer(
        self, key: str, max_bytes: int, check: Check | None = None
    ) -> AbstractContextManager[FileWriter]: ...
    def put(
        self, key: str, chunks: Iterable[bytes], max_bytes: int, check: Check | None = None
    ) -> StoredFile: ...
    def open(self, key: str) -> BinaryIO: ...
    def link_or_copy(self, source_key: str, target_key: str) -> StoredFile: ...
    def delete(self, key: str) -> None: ...
    def sha256(self, key: str) -> str: ...
    def exists(self, key: str) -> bool: ...


class LocalFileStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()

    def __repr__(self) -> str:
        return f"LocalFileStore(root={self._root})"

    def _path(self, key: str) -> Path:
        parts = PurePosixPath(key).parts
        safe = (
            bool(parts)  # "." has no parts and would resolve to the root itself
            and "\\" not in key
            and "//" not in key
            and not PurePosixPath(key).is_absolute()
            and all(part not in {"", ".", ".."} for part in parts)
        )
        if not safe:
            raise FileStoreError(f"{key!r} is not a safe storage key")
        path = (self._root / Path(*parts)).resolve()
        if not path.is_relative_to(self._root):
            raise FileStoreError(f"{key!r} is not a safe storage key")
        return path

    @contextmanager
    def writer(self, key: str, max_bytes: int, check: Check | None = None) -> Iterator[FileWriter]:
        """Write a file atomically. On any exception, nothing is left behind.

        ``check`` sees the complete temporary file before it gets its final path, and
        rejects it by raising.
        """
        final = self._path(key)
        final.parent.mkdir(parents=True, exist_ok=True)
        # Short random name: same directory (so the rename is atomic), and well within
        # Windows' 260-character path limit for local development.
        temporary = final.with_name(f".partial-{secrets.token_hex(8)}")
        try:
            with temporary.open("xb") as handle:
                writer = FileWriter(handle, max_bytes)
                yield writer
                handle.flush()
                os.fsync(handle.fileno())
            if check is not None:
                check(temporary)
            os.replace(temporary, final)
        finally:
            temporary.unlink(missing_ok=True)

    def put(
        self, key: str, chunks: Iterable[bytes], max_bytes: int, check: Check | None = None
    ) -> StoredFile:
        with self.writer(key, max_bytes, check) as writer:
            for chunk in chunks:
                writer.write(chunk)
        return StoredFile(key=key, size_bytes=writer.size_bytes, sha256=writer.sha256)

    def open(self, key: str) -> BinaryIO:
        return self._path(key).open("rb")

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def link_or_copy(self, source_key: str, target_key: str) -> StoredFile:
        """A hard link where the filesystem allows it (no extra space), else a byte copy."""
        source, target = self._path(source_key), self._path(target_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(source, target)
        except OSError:
            with source.open("rb") as handle:
                self.put(target_key, iter(lambda: handle.read(_READ_CHUNK), b""), max_bytes=2**63)
        return StoredFile(
            key=target_key, size_bytes=target.stat().st_size, sha256=self.sha256(target_key)
        )

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def sha256(self, key: str) -> str:
        digest = hashlib.sha256()
        with self._path(key).open("rb") as handle:
            for chunk in iter(lambda: handle.read(_READ_CHUNK), b""):
                digest.update(chunk)
        return digest.hexdigest()


__all__ = [
    "FileStore",
    "FileStoreError",
    "FileTooLarge",
    "FileWriter",
    "LocalFileStore",
    "StoredFile",
    "run_copy_key",
    "upload_key",
]
