"""LocalFileStore: atomic writes, size limits, hashes, safe paths (P1-05; Execution s9)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from threadline.core.files import (
    FileStoreError,
    FileTooLarge,
    LocalFileStore,
    run_copy_key,
    upload_key,
)
from threadline.core.ids import new_id

DATA = os.urandom(200_000)


def _files_under(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def _chunks(data: bytes, size: int = 65_536) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


def test_put_records_size_and_sha256(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)
    stored = store.put("uploads/ws/a", _chunks(DATA), max_bytes=1_000_000)
    assert stored.size_bytes == len(DATA)
    assert stored.sha256 == hashlib.sha256(DATA).hexdigest()
    assert (tmp_path / "uploads/ws/a").read_bytes() == DATA
    assert store.sha256("uploads/ws/a") == stored.sha256


def test_file_has_no_final_path_until_it_is_complete(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)
    with store.writer("uploads/ws/b", max_bytes=1_000_000) as writer:
        writer.write(DATA[:1000])
        assert not (tmp_path / "uploads/ws/b").exists()
        writer.write(DATA[1000:])
        assert not (tmp_path / "uploads/ws/b").exists()
    assert (tmp_path / "uploads/ws/b").read_bytes() == DATA


def test_too_large_leaves_nothing_behind(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)
    with pytest.raises(FileTooLarge) as info:
        store.put("uploads/ws/c", _chunks(DATA), max_bytes=100_000)
    assert info.value.max_bytes == 100_000
    assert _files_under(tmp_path) == []


def test_a_failure_mid_write_leaves_nothing_behind(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)

    def interrupted_upload() -> None:
        with store.writer("uploads/ws/d", max_bytes=10**6) as writer:
            writer.write(DATA[:5000])
            raise ConnectionError("client went away")

    with pytest.raises(ConnectionError):
        interrupted_upload()
    assert _files_under(tmp_path) == []


def test_a_failed_check_leaves_nothing_behind(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)

    def reject(path: Path) -> None:
        assert path.read_bytes() == DATA  # the check sees the complete content
        raise FileStoreError("not acceptable")

    with pytest.raises(FileStoreError, match="not acceptable"):
        store.put("uploads/ws/e", _chunks(DATA), max_bytes=10**6, check=reject)
    assert _files_under(tmp_path) == []


@pytest.mark.parametrize(
    "key",
    ["", "/etc/passwd", "../outside", "uploads/../../outside", "uploads\\ws\\x", "uploads//x", "."],
)
def test_unsafe_keys_are_refused(tmp_path: Path, key: str) -> None:
    store = LocalFileStore(tmp_path / "data")
    with pytest.raises(FileStoreError, match="not a safe storage key"):
        store.put(key, [b"x"], max_bytes=10)
    assert not (tmp_path / "outside").exists()


def test_link_or_copy_gives_an_identical_file(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)
    original = store.put("uploads/ws/f", _chunks(DATA), max_bytes=10**6)
    copied = store.link_or_copy("uploads/ws/f", "runs/ws/run/source.csv")
    assert copied.sha256 == original.sha256
    assert copied.size_bytes == original.size_bytes
    with store.open("runs/ws/run/source.csv") as handle:
        assert handle.read() == DATA


def test_delete_is_idempotent(tmp_path: Path) -> None:
    store = LocalFileStore(tmp_path)
    store.put("uploads/ws/g", [b"abc"], max_bytes=10)
    store.delete("uploads/ws/g")
    store.delete("uploads/ws/g")
    assert not store.exists("uploads/ws/g")


def test_keys_are_built_from_ids_only() -> None:
    ws, upload, run = new_id(), new_id(), new_id()
    assert upload_key(ws, upload) == f"uploads/{ws}/{upload}"
    assert run_copy_key(ws, run, "csv") == f"runs/{ws}/{run}/source.csv"
    with pytest.raises(ValueError, match="UUIDv7"):
        upload_key("../../etc", upload)
    with pytest.raises(ValueError, match="extension"):
        run_copy_key(ws, run, "csv/../../x")
