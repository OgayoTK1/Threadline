"""Credential vault: seal and open connection secrets per workspace (TAD section 10).

Each workspace has one active DEK, stored only wrapped by a master key in
``meta.data_keys``. A secret is sealed with the workspace's active DEK and stored as
``connections.ciphertext``, ``data_key_id`` and ``key_version``. ``key_version`` is the
envelope format version (decided 24 Dec 2026): 1 means Fernet under the DEK named by
``data_key_id``.

Decryption happens only here, just before a connector opens a connection; plaintext
leaves only as ``SecretStr``. The vault runs on the caller's SQLAlchemy connection and
never commits: the caller owns the transaction.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from pydantic import SecretStr
from sqlalchemy import Connection, text

from threadline.core.ids import new_id
from threadline.security import envelope
from threadline.security.keys import KeyProvider, KeyringError, WrappedKey

ENVELOPE_FORMAT: Final = 1


class VaultError(RuntimeError):
    """A secret cannot be sealed or opened. Messages never contain secrets or keys."""


@dataclass(frozen=True)
class SealedCredential:
    ciphertext: bytes
    data_key_id: str
    key_version: int

    def __repr__(self) -> str:
        return f"SealedCredential(data_key_id={self.data_key_id}, key_version={self.key_version})"


@dataclass(frozen=True)
class DataKeyRow:
    id: str
    workspace_id: str
    wrapped: WrappedKey
    status: str


def _row(values: tuple[object, ...]) -> DataKeyRow:
    key_id, workspace_id, wrapped_dek, kek_version, status = values
    if not isinstance(wrapped_dek, bytes | memoryview) or not isinstance(kek_version, int):
        raise VaultError("data_keys row has an unexpected shape")
    return DataKeyRow(
        id=str(key_id),
        workspace_id=str(workspace_id),
        wrapped=WrappedKey(ciphertext=bytes(wrapped_dek), kek_version=kek_version),
        status=str(status),
    )


_KEY_COLUMNS = "id, workspace_id, wrapped_dek, kek_version, status"


def active_data_key(connection: Connection, workspace_id: str) -> DataKeyRow | None:
    row = connection.execute(
        text(
            f"SELECT {_KEY_COLUMNS} FROM meta.data_keys "  # noqa: S608  # constant column list
            "WHERE workspace_id = :ws AND status = 'active'"
        ),
        {"ws": workspace_id},
    ).first()
    return _row(tuple(row)) if row is not None else None


def data_key(connection: Connection, workspace_id: str, key_id: str) -> DataKeyRow | None:
    """A data key, only if it belongs to ``workspace_id`` (workspace isolation)."""
    row = connection.execute(
        text(
            f"SELECT {_KEY_COLUMNS} FROM meta.data_keys "  # noqa: S608  # constant column list
            "WHERE workspace_id = :ws AND id = :id"
        ),
        {"ws": workspace_id, "id": key_id},
    ).first()
    return _row(tuple(row)) if row is not None else None


def insert_data_key(connection: Connection, workspace_id: str, wrapped: WrappedKey) -> str:
    key_id = new_id()
    connection.execute(
        text(
            "INSERT INTO meta.data_keys (id, workspace_id, wrapped_dek, kek_version, status) "
            "VALUES (:id, :ws, :wrapped, :kek, 'active')"
        ),
        {
            "id": key_id,
            "ws": workspace_id,
            "wrapped": wrapped.ciphertext,
            "kek": wrapped.kek_version,
        },
    )
    return key_id


def unwrap(provider: KeyProvider, key: DataKeyRow) -> bytes:
    try:
        return provider.unwrap(key.wrapped)
    except KeyringError as exc:
        raise VaultError(str(exc)) from None


class CredentialVault:
    def __init__(self, provider: KeyProvider, connection: Connection) -> None:
        self._provider = provider
        self._connection = connection

    def create_workspace_key(self, workspace_id: str) -> str:
        """Generate the workspace's DEK and store it wrapped by the current master key."""
        if active_data_key(self._connection, workspace_id) is not None:
            raise VaultError("workspace already has an active data key")
        wrapped = self._provider.wrap(envelope.new_data_key())
        return insert_data_key(self._connection, workspace_id, wrapped)

    def seal(self, workspace_id: str, secret: SecretStr) -> SealedCredential:
        key = active_data_key(self._connection, workspace_id)
        if key is None:
            raise VaultError("workspace has no active data key")
        dek = unwrap(self._provider, key)
        return SealedCredential(
            ciphertext=envelope.seal_secret(dek, secret),
            data_key_id=key.id,
            key_version=ENVELOPE_FORMAT,
        )

    def open(self, workspace_id: str, sealed: SealedCredential) -> SecretStr:
        if sealed.key_version != ENVELOPE_FORMAT:
            raise VaultError(f"envelope format {sealed.key_version} is not supported")
        key = data_key(self._connection, workspace_id, sealed.data_key_id)
        if key is None:
            raise VaultError("credential's data key is not a data key of this workspace")
        if key.status == "retired":
            raise VaultError(f"data key {key.id} is retired")
        try:
            return envelope.open_secret(unwrap(self._provider, key), sealed.ciphertext)
        except envelope.DecryptionError as exc:
            raise VaultError(str(exc)) from None
