"""POST /uploads against real PostgreSQL and a temporary data volume (P1-05; Exec s9)."""

from __future__ import annotations

import hashlib
import io
import os
import secrets
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import create_async_engine

from tests.integration.conftest import MIGRATOR
from threadline.api.app import build_app
from threadline.api.deps import AppContext
from threadline.core.files import LocalFileStore
from threadline.db.urls import sqlalchemy_url
from threadline.security.keys import KeyringFileProvider, format_keyring, generate_kek
from threadline.security.sessions import TokenSigner

pytestmark = pytest.mark.integration

ORIGIN = "https://testserver"
LIMIT = 64 * 1024  # a small limit keeps the size tests fast; production is TL_UPLOAD_MAX_MB
CSV = b"order_id,total\n1001,25.00\n1002,13.50\n"


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def api(meta: dict[str, str], tmp_path: Path, data_dir: Path) -> Iterator[TestClient]:
    keyring = tmp_path / "kek"
    keyring.write_text(format_keyring({1: generate_kek()}), encoding="utf-8")
    ctx = AppContext(
        engine=create_async_engine(sqlalchemy_url(meta["threadline_api"]), poolclass=pool.NullPool),
        signer=TokenSigner(secrets.token_bytes(32)),
        key_provider=KeyringFileProvider(keyring),
        allowed_origins=(ORIGIN,),
        file_store=LocalFileStore(data_dir),
        upload_max_bytes=LIMIT,
    )
    with TestClient(build_app({}, ctx), base_url=ORIGIN) as client:
        yield client


@pytest.fixture
def session(api: TestClient) -> dict[str, Any]:
    response = api.post(
        "/api/v1/auth/signup",
        json={
            "email": f"user-{secrets.token_hex(4)}@example.com",
            "password": secrets.token_urlsafe(18),
            "workspace_name": "Acme",
        },
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    body["headers"] = {"Authorization": f"Bearer {body['token']['access_token']}"}
    return body


def _xlsx(*, macros: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as workbook:
        workbook.writestr("[Content_Types].xml", "<Types/>")
        workbook.writestr("xl/workbook.xml", "<workbook/>")
        if macros:
            workbook.writestr("xl/vbaProject.bin", b"\x00macro")
    return buffer.getvalue()


def _upload(api: TestClient, session: dict[str, Any], name: str, content: bytes) -> Any:
    return api.post("/api/v1/uploads", files={"file": (name, content)}, headers=session["headers"])


def _rows(meta: dict[str, str]) -> list[tuple[Any, ...]]:
    with psycopg.connect(meta[MIGRATOR], autocommit=True) as conn:
        return conn.execute(
            "SELECT id::text, workspace_id::text, filename, storage_uri, size_bytes, sha256 "
            "FROM meta.uploads"
        ).fetchall()


def _files(data_dir: Path) -> list[Path]:
    return [p for p in data_dir.rglob("*") if p.is_file()] if data_dir.exists() else []


# ---------------------------------------------------------------- accepted uploads


def test_csv_upload_is_stored_with_its_hash(
    api: TestClient, session: dict[str, Any], meta: dict[str, str], data_dir: Path
) -> None:
    response = _upload(api, session, "orders.csv", CSV)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["filename"] == "orders.csv"
    assert body["size_bytes"] == len(CSV)
    assert body["sha256"] == hashlib.sha256(CSV).hexdigest()

    workspace_id = session["workspace"]["workspace_id"]
    (row,) = _rows(meta)
    assert row == (
        body["upload_id"],
        workspace_id,
        "orders.csv",
        f"uploads/{workspace_id}/{body['upload_id']}",
        len(CSV),
        body["sha256"],
    )
    (stored,) = _files(data_dir)
    assert stored == data_dir / "uploads" / workspace_id / body["upload_id"]
    assert stored.read_bytes() == CSV


def test_a_real_xlsx_is_accepted(api: TestClient, session: dict[str, Any]) -> None:
    assert _upload(api, session, "Inventory.XLSX", _xlsx()).status_code == 201


def test_a_traversal_filename_keeps_only_its_basename(
    api: TestClient, session: dict[str, Any], data_dir: Path
) -> None:
    response = _upload(api, session, "..\\..\\..//etc/evil.csv", CSV)
    assert response.status_code == 201
    assert response.json()["filename"] == "evil.csv"
    (stored,) = _files(data_dir)
    assert stored.is_relative_to(data_dir / "uploads")
    assert "evil" not in str(stored)  # the path is built from IDs only


# ---------------------------------------------------------------- the size limit


def test_an_upload_over_the_limit_is_refused_and_leaves_nothing(
    api: TestClient, session: dict[str, Any], meta: dict[str, str], data_dir: Path
) -> None:
    response = _upload(api, session, "big.csv", os.urandom(LIMIT + 1))
    assert response.status_code == 413
    assert response.json()["code"] == "upload_too_large"
    assert _rows(meta) == []
    assert _files(data_dir) == []  # no final file and no partial file


def test_an_upload_at_the_limit_is_accepted(api: TestClient, session: dict[str, Any]) -> None:
    assert _upload(api, session, "edge.csv", b"x" * LIMIT).status_code == 201


def test_the_limit_holds_while_streaming_without_a_content_length(
    api: TestClient, session: dict[str, Any], meta: dict[str, str], data_dir: Path
) -> None:
    boundary = "threadline-test-boundary"
    head = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="stream.csv"\r\nContent-Type: text/csv\r\n\r\n'
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    sent: list[int] = []

    def body() -> Iterator[bytes]:  # chunked transfer: no Content-Length to check up front
        yield head
        for _ in range(64):  # 64 x 8 KiB = 512 KiB, eight times the limit
            sent.append(1)
            yield os.urandom(8192)
        yield tail

    response = api.post(
        "/api/v1/uploads",
        content=body(),
        headers={**session["headers"], "Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert response.status_code == 413
    assert _rows(meta) == []
    assert _files(data_dir) == []


def test_a_declared_length_over_the_limit_is_refused_before_reading(
    api: TestClient, session: dict[str, Any]
) -> None:
    response = api.post(
        "/api/v1/uploads",
        content=b"",
        headers={
            **session["headers"],
            "Content-Type": "multipart/form-data; boundary=x",
            "Content-Length": str(LIMIT + 2 * 1024 * 1024),
        },
    )
    assert response.status_code == 413


# ---------------------------------------------------------------- refused content


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("legacy.xls", b"\xd0\xcf\x11\xe0", ".xls files are not accepted; save as .xlsx"),
        ("macros.xlsm", b"PK\x03\x04", ".xlsm files are not accepted; save as .xlsx"),
        ("notes.txt", b"hello", "only .csv and .xlsx files are accepted"),
        ("noextension", b"hello", "only .csv and .xlsx files are accepted"),
        ("fake.xlsx", b"order_id\n1\n", "the file is not a valid .xlsx workbook"),
        ("empty.csv", b"", "the file is empty"),
    ],
)
def test_refused_files(
    api: TestClient,
    session: dict[str, Any],
    meta: dict[str, str],
    data_dir: Path,
    name: str,
    content: bytes,
    message: str,
) -> None:
    response = _upload(api, session, name, content)
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "validation_error"
    assert body["field_errors"] == [["$.file", message]]
    assert _rows(meta) == []
    assert _files(data_dir) == []


def test_a_workbook_with_macros_named_xlsx_is_refused(
    api: TestClient, session: dict[str, Any], data_dir: Path
) -> None:
    response = _upload(api, session, "report.xlsx", _xlsx(macros=True))
    assert response.status_code == 422
    assert response.json()["field_errors"] == [
        ["$.file", "macro-enabled workbooks are not accepted"]
    ]
    assert _files(data_dir) == []


def test_a_body_without_a_file_is_refused(api: TestClient, session: dict[str, Any]) -> None:
    response = api.post("/api/v1/uploads", data={"note": "no file"}, headers=session["headers"])
    assert response.status_code == 422


def test_a_non_multipart_body_is_refused(api: TestClient, session: dict[str, Any]) -> None:
    response = api.post("/api/v1/uploads", json={"file": "x"}, headers=session["headers"])
    assert response.status_code == 422
    assert response.json()["field_errors"] == [["$", "expected a multipart/form-data body"]]


# ---------------------------------------------------------------- access


def test_uploads_need_the_operator_role(
    api: TestClient, session: dict[str, Any], meta: dict[str, str]
) -> None:
    with psycopg.connect(meta[MIGRATOR], autocommit=True) as conn:
        conn.execute(
            "UPDATE meta.workspace_members SET role = 'viewer' WHERE user_id = %s",
            (session["user"]["user_id"],),
        )
    assert _upload(api, session, "orders.csv", CSV).status_code == 403


def test_each_workspace_stores_under_its_own_folder(
    api: TestClient, session: dict[str, Any], data_dir: Path
) -> None:
    _upload(api, session, "orders.csv", CSV)
    workspaces = {p.relative_to(data_dir / "uploads").parts[0] for p in _files(data_dir)}
    assert workspaces == {session["workspace"]["workspace_id"]}
