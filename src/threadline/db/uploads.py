"""Repository for meta.uploads (Database Design section 4). Async; never commits."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection


async def insert_upload(
    conn: AsyncConnection,
    *,
    upload_id: str,
    workspace_id: str,
    filename: str,
    storage_uri: str,
    size_bytes: int,
    sha256: str,
) -> None:
    await conn.execute(
        text(
            "INSERT INTO meta.uploads "
            "(id, workspace_id, filename, storage_uri, size_bytes, sha256) "
            "VALUES (:id, :ws, :filename, :uri, :size, :sha)"
        ),
        {
            "id": upload_id,
            "ws": workspace_id,
            "filename": filename,
            "uri": storage_uri,
            "size": size_bytes,
            "sha": sha256,
        },
    )
