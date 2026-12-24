"""Key rotation (TAD section 10, "Rotation"; Operations section 5.9).

Master key (KEK): add the new key to the keyring as the highest version, then
:func:`rewrap_data_keys` re-wraps every DEK with it. The old version stays in the keyring
until :func:`data_keys_on_kek` reports zero, then its line is removed.

Workspace key (DEK): :func:`rotate_workspace_key` marks the old key ``decrypt_only``,
creates a new active key, re-encrypts every credential of the workspace with MultiFernet,
and retires the old key once nothing references it.

Both run on the caller's connection and never commit, so a rotation is all-or-nothing in
the caller's transaction. The ``threadline keys`` CLI wraps these functions (decided
24 Dec 2026: built later, with the CLI).
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Connection, text

from threadline.security import envelope
from threadline.security.keys import KeyProvider, WrappedKey
from threadline.security.vault import (
    ENVELOPE_FORMAT,
    DataKeyRow,
    VaultError,
    insert_data_key,
    unwrap,
)


def data_keys_on_kek(connection: Connection, kek_version: int) -> int:
    """How many DEKs are still wrapped by ``kek_version``."""
    count = connection.execute(
        text("SELECT count(*) FROM meta.data_keys WHERE kek_version = :v"), {"v": kek_version}
    ).scalar_one()
    return int(count)


def rewrap_data_keys(connection: Connection, provider: KeyProvider) -> int:
    """Re-wrap every DEK not yet on the current master key. Returns how many changed."""
    current = provider.current_kek_version()
    rows = connection.execute(
        text(
            "SELECT id, workspace_id, wrapped_dek, kek_version, status FROM meta.data_keys "
            "WHERE kek_version <> :current ORDER BY id FOR UPDATE"
        ),
        {"current": current},
    ).all()
    for row in rows:
        key = DataKeyRow(
            id=str(row[0]),
            workspace_id=str(row[1]),
            wrapped=WrappedKey(ciphertext=bytes(row[2]), kek_version=int(row[3])),
            status=str(row[4]),
        )
        rewrapped = provider.wrap(unwrap(provider, key))
        connection.execute(
            text("UPDATE meta.data_keys SET wrapped_dek = :w, kek_version = :v WHERE id = :id"),
            {"w": rewrapped.ciphertext, "v": rewrapped.kek_version, "id": key.id},
        )
    return len(rows)


@dataclass(frozen=True)
class WorkspaceKeyRotation:
    new_key_id: str
    retired_key_ids: tuple[str, ...]
    reencrypted: int


def rotate_workspace_key(
    connection: Connection, provider: KeyProvider, workspace_id: str
) -> WorkspaceKeyRotation:
    """Replace the workspace's DEK and re-encrypt all of its stored credentials."""
    old_rows = connection.execute(
        text(
            "SELECT id, workspace_id, wrapped_dek, kek_version, status FROM meta.data_keys "
            "WHERE workspace_id = :ws AND status IN ('active', 'decrypt_only') FOR UPDATE"
        ),
        {"ws": workspace_id},
    ).all()
    if not old_rows:
        raise VaultError("workspace has no data key to rotate")
    old_keys = [
        DataKeyRow(
            id=str(r[0]),
            workspace_id=str(r[1]),
            wrapped=WrappedKey(ciphertext=bytes(r[2]), kek_version=int(r[3])),
            status=str(r[4]),
        )
        for r in old_rows
    ]
    old_ids = [k.id for k in old_keys]
    old_deks = [unwrap(provider, k) for k in old_keys]

    # Old keys stop encrypting first, so the one-active-key index admits the new one.
    connection.execute(
        text(
            "UPDATE meta.data_keys SET status = 'decrypt_only' WHERE id = ANY(CAST(:ids AS uuid[]))"
        ),
        {"ids": old_ids},
    )
    new_dek = envelope.new_data_key()
    new_key_id = insert_data_key(connection, workspace_id, provider.wrap(new_dek))

    credentials = connection.execute(
        text(
            "SELECT id, ciphertext FROM meta.connections "
            "WHERE workspace_id = :ws AND ciphertext IS NOT NULL FOR UPDATE"
        ),
        {"ws": workspace_id},
    ).all()
    for connection_id, ciphertext in credentials:
        try:
            resealed = envelope.reseal(new_dek, old_deks, bytes(ciphertext))
        except envelope.DecryptionError as exc:
            raise VaultError(f"connection {connection_id}: {exc}") from None
        connection.execute(
            text(
                "UPDATE meta.connections SET ciphertext = :c, data_key_id = :dk, "
                "key_version = :kv, updated_at = now() WHERE id = :id"
            ),
            {"c": resealed, "dk": new_key_id, "kv": ENVELOPE_FORMAT, "id": connection_id},
        )

    connection.execute(
        text(
            "UPDATE meta.data_keys SET status = 'retired', retired_at = now() "
            "WHERE id = ANY(CAST(:ids AS uuid[]))"
        ),
        {"ids": old_ids},
    )
    return WorkspaceKeyRotation(
        new_key_id=new_key_id, retired_key_ids=tuple(old_ids), reencrypted=len(credentials)
    )
