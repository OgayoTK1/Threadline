"""Credential vault and key rotation against real PostgreSQL (P1-03; TAD section 10)."""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr
from sqlalchemy import Connection, create_engine, pool, text

from tests.integration.conftest import MIGRATOR
from threadline.core.ids import new_id
from threadline.security.keys import KeyringFileProvider, format_keyring, generate_kek
from threadline.security.rotation import data_keys_on_kek, rewrap_data_keys, rotate_workspace_key
from threadline.security.vault import ENVELOPE_FORMAT, CredentialVault, SealedCredential, VaultError

pytestmark = pytest.mark.integration

KEK_1 = generate_kek()
KEK_2 = generate_kek()
# Fake credentials are generated per run, so no secret-looking literal is in the code.
SHOPIFY_TOKEN = secrets.token_hex(16)
PG_PASSWORD = secrets.token_urlsafe(16)


@pytest.fixture
def db(meta: dict[str, str]) -> Iterator[Connection]:
    """A connection to the migrated metadata database, as its owner, in one transaction."""
    url = meta[MIGRATOR].replace("postgresql://", "postgresql+psycopg://", 1)
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.connect() as connection:
        yield connection
    engine.dispose()


def _provider(tmp_path: Path, keys: dict[int, str], name: str = "kek") -> KeyringFileProvider:
    path = tmp_path / name
    path.write_text(format_keyring(keys), encoding="utf-8")
    return KeyringFileProvider(path)


def _workspace(db: Connection) -> str:
    workspace_id = new_id()
    db.execute(
        text("INSERT INTO meta.workspaces (id, name, pii_hash_salt) VALUES (:id, 'Acme', :salt)"),
        {"id": workspace_id, "salt": os.urandom(32)},
    )
    return workspace_id


def _store_connection(db: Connection, workspace_id: str, sealed: SealedCredential) -> str:
    connection_id = new_id()
    db.execute(
        text(
            "INSERT INTO meta.connections (id, workspace_id, role, kind, name, settings, "
            "ciphertext, data_key_id, key_version) VALUES (:id, :ws, 'destination', 'postgres', "
            "'Warehouse', '{}', :ciphertext, :dk, :kv)"
        ),
        {
            "id": connection_id,
            "ws": workspace_id,
            "ciphertext": sealed.ciphertext,
            "dk": sealed.data_key_id,
            "kv": sealed.key_version,
        },
    )
    return connection_id


def _load_connection(db: Connection, connection_id: str) -> SealedCredential:
    row = db.execute(
        text("SELECT ciphertext, data_key_id, key_version FROM meta.connections WHERE id = :id"),
        {"id": connection_id},
    ).one()
    return SealedCredential(ciphertext=bytes(row[0]), data_key_id=str(row[1]), key_version=row[2])


# ---------------------------------------------------------------- envelope encryption


def test_workspace_key_is_stored_only_wrapped(db: Connection, tmp_path: Path) -> None:
    provider = _provider(tmp_path, {1: KEK_1})
    workspace_id = _workspace(db)
    key_id = CredentialVault(provider, db).create_workspace_key(workspace_id)
    row = db.execute(
        text("SELECT wrapped_dek, kek_version, status FROM meta.data_keys WHERE id = :id"),
        {"id": key_id},
    ).one()
    assert row[1] == 1
    assert row[2] == "active"
    assert bytes(row[0]).startswith(b"gAAAAA")  # a Fernet token, not a raw key


def test_secret_round_trips_through_the_database(db: Connection, tmp_path: Path) -> None:
    vault = CredentialVault(_provider(tmp_path, {1: KEK_1}), db)
    workspace_id = _workspace(db)
    vault.create_workspace_key(workspace_id)

    sealed = vault.seal(workspace_id, SecretStr(PG_PASSWORD))
    connection_id = _store_connection(db, workspace_id, sealed)
    stored = _load_connection(db, connection_id)

    assert PG_PASSWORD.encode() not in stored.ciphertext
    assert stored.key_version == ENVELOPE_FORMAT
    assert vault.open(workspace_id, stored).get_secret_value() == PG_PASSWORD


def test_sealing_needs_a_workspace_key(db: Connection, tmp_path: Path) -> None:
    vault = CredentialVault(_provider(tmp_path, {1: KEK_1}), db)
    with pytest.raises(VaultError, match="no active data key"):
        vault.seal(_workspace(db), SecretStr(PG_PASSWORD))


def test_one_workspace_cannot_open_another_workspaces_secret(
    db: Connection, tmp_path: Path
) -> None:
    vault = CredentialVault(_provider(tmp_path, {1: KEK_1}), db)
    owner, intruder = _workspace(db), _workspace(db)
    vault.create_workspace_key(owner)
    vault.create_workspace_key(intruder)
    sealed = vault.seal(owner, SecretStr(PG_PASSWORD))
    with pytest.raises(VaultError, match="not a data key of this workspace"):
        vault.open(intruder, sealed)


def test_unknown_envelope_format_is_rejected(db: Connection, tmp_path: Path) -> None:
    vault = CredentialVault(_provider(tmp_path, {1: KEK_1}), db)
    workspace_id = _workspace(db)
    vault.create_workspace_key(workspace_id)
    sealed = vault.seal(workspace_id, SecretStr(PG_PASSWORD))
    future = SealedCredential(sealed.ciphertext, sealed.data_key_id, key_version=2)
    with pytest.raises(VaultError, match="envelope format 2"):
        vault.open(workspace_id, future)


def test_no_plaintext_credential_column_exists(db: Connection) -> None:
    columns = {
        row[0]
        for row in db.execute(
            text("SELECT column_name FROM information_schema.columns WHERE table_schema = 'meta'")
        )
    }
    words = ("password", "secret", "token", "credential", "plaintext", "dsn", "api_key")
    # Columns whose names match but which hold no recoverable secret, each with its reason:
    not_secrets = {
        "token_hash",  # refresh_tokens: SHA-256 of the opaque token, never the token
        "password_hash",  # users: Argon2id hash of the login password (TAD section 10)
        "input_tokens",  # ai_traces: LLM token counts
        "output_tokens",  # ai_traces: LLM token counts
    }
    suspicious = sorted(c for c in columns if any(w in c for w in words) and c not in not_secrets)
    assert suspicious == []
    # Secrets live only in connections.ciphertext, as bytes:
    data_type = db.execute(
        text(
            "SELECT data_type FROM information_schema.columns "
            "WHERE table_schema = 'meta' AND table_name = 'connections' "
            "AND column_name = 'ciphertext'"
        )
    ).scalar_one()
    assert data_type == "bytea"


# ---------------------------------------------------------------- master key (KEK) rotation


def test_master_key_rotation_rewraps_every_workspace_key(db: Connection, tmp_path: Path) -> None:
    v1 = _provider(tmp_path, {1: KEK_1}, "v1")
    workspaces = [_workspace(db) for _ in range(3)]
    sealed = {}
    for workspace_id in workspaces:
        CredentialVault(v1, db).create_workspace_key(workspace_id)
        sealed[workspace_id] = CredentialVault(v1, db).seal(workspace_id, SecretStr(SHOPIFY_TOKEN))

    both = _provider(tmp_path, {1: KEK_1, 2: KEK_2}, "both")
    assert data_keys_on_kek(db, 1) == 3
    assert rewrap_data_keys(db, both) == 3
    assert data_keys_on_kek(db, 1) == 0
    assert rewrap_data_keys(db, both) == 0  # idempotent: nothing left on the old version

    v2_only = _provider(tmp_path, {2: KEK_2}, "v2")  # version 1 retired from the keyring
    for workspace_id in workspaces:
        opened = CredentialVault(v2_only, db).open(workspace_id, sealed[workspace_id])
        assert opened.get_secret_value() == SHOPIFY_TOKEN


def test_secret_is_unreadable_once_its_master_key_is_retired_too_early(
    db: Connection, tmp_path: Path
) -> None:
    v1 = _provider(tmp_path, {1: KEK_1}, "v1")
    workspace_id = _workspace(db)
    CredentialVault(v1, db).create_workspace_key(workspace_id)
    sealed = CredentialVault(v1, db).seal(workspace_id, SecretStr(SHOPIFY_TOKEN))
    v2_only = _provider(tmp_path, {2: KEK_2}, "v2")  # skipped the re-wrap
    with pytest.raises(VaultError, match="master key version 1 is not in the keyring"):
        CredentialVault(v2_only, db).open(workspace_id, sealed)


# ---------------------------------------------------------------- workspace key (DEK) rotation


def test_workspace_key_rotation_reencrypts_credentials(db: Connection, tmp_path: Path) -> None:
    provider = _provider(tmp_path, {1: KEK_1})
    vault = CredentialVault(provider, db)
    workspace_id = _workspace(db)
    old_key = vault.create_workspace_key(workspace_id)
    first = _store_connection(db, workspace_id, vault.seal(workspace_id, SecretStr(PG_PASSWORD)))
    second = _store_connection(db, workspace_id, vault.seal(workspace_id, SecretStr(SHOPIFY_TOKEN)))
    before = _load_connection(db, first).ciphertext

    result = rotate_workspace_key(db, provider, workspace_id)

    assert result.reencrypted == 2
    assert result.new_key_id != old_key
    statuses: dict[str, str] = dict(
        db.execute(
            text("SELECT id::text, status FROM meta.data_keys WHERE workspace_id = :ws"),
            {"ws": workspace_id},
        ).all()
    )
    assert statuses == {old_key: "retired", result.new_key_id: "active"}
    for connection_id, expected in ((first, PG_PASSWORD), (second, SHOPIFY_TOKEN)):
        stored = _load_connection(db, connection_id)
        assert stored.data_key_id == result.new_key_id
        assert vault.open(workspace_id, stored).get_secret_value() == expected
    assert _load_connection(db, first).ciphertext != before


def test_retired_workspace_key_cannot_open_or_seal(db: Connection, tmp_path: Path) -> None:
    provider = _provider(tmp_path, {1: KEK_1})
    vault = CredentialVault(provider, db)
    workspace_id = _workspace(db)
    vault.create_workspace_key(workspace_id)
    stale = vault.seal(workspace_id, SecretStr(PG_PASSWORD))  # never stored, so not re-encrypted
    rotate_workspace_key(db, provider, workspace_id)
    with pytest.raises(VaultError, match="is retired"):
        vault.open(workspace_id, stale)
    assert vault.seal(workspace_id, SecretStr("x")).data_key_id != stale.data_key_id


def test_rotation_leaves_other_workspaces_alone(db: Connection, tmp_path: Path) -> None:
    provider = _provider(tmp_path, {1: KEK_1})
    vault = CredentialVault(provider, db)
    rotated, untouched = _workspace(db), _workspace(db)
    vault.create_workspace_key(rotated)
    untouched_key = vault.create_workspace_key(untouched)
    other = _store_connection(db, untouched, vault.seal(untouched, SecretStr(PG_PASSWORD)))

    rotate_workspace_key(db, provider, rotated)

    assert _load_connection(db, other).data_key_id == untouched_key
