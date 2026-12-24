"""Master-key keyring and envelope encryption (P1-03; TAD section 10)."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from pydantic import SecretStr

from threadline.core.settings import Environment, Settings
from threadline.security import envelope
from threadline.security.keys import (
    DockerSecretKeyProvider,
    KeyringError,
    KeyringFileProvider,
    LocalFileKeyProvider,
    WrappedKey,
    format_keyring,
    generate_kek,
    key_provider_for,
)

KEK_1 = generate_kek()
KEK_2 = generate_kek()


def _keyring(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "threadline_kek"
    path.write_text(content, encoding="utf-8")
    return path


# ---------------------------------------------------------------- keyring file


def test_highest_version_is_current(tmp_path: Path) -> None:
    provider = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1, 2: KEK_2})))
    assert provider.current_kek_version() == 2
    assert provider.kek_versions() == (1, 2)


def test_blank_lines_and_comments_are_ignored(tmp_path: Path) -> None:
    path = _keyring(tmp_path, f"# master keys\n\n1:{KEK_1}\n  \n")
    assert KeyringFileProvider(path).kek_versions() == (1,)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "holds no keys"),
        ("# only a comment\n", "holds no keys"),
        (f"{KEK_1}\n", "line 1 is not 'version:key'"),
        (f"0:{KEK_1}\n", "line 1: version must be a whole number >= 1"),
        (f"v1:{KEK_1}\n", "line 1: version must be a whole number >= 1"),
        (f"1:{KEK_1}\n1:{KEK_2}\n", "line 2: version 1 appears twice"),
        ("1:not-a-fernet-key\n", "line 1: key for version 1 is not a valid Fernet key"),
    ],
)
def test_malformed_keyrings_are_rejected(tmp_path: Path, content: str, message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        KeyringFileProvider(_keyring(tmp_path, content))


def test_missing_keyring_file(tmp_path: Path) -> None:
    with pytest.raises(KeyringError, match="cannot be read"):
        KeyringFileProvider(tmp_path / "absent")


def test_errors_never_contain_key_material(tmp_path: Path) -> None:
    secretish = "1:" + KEK_1[:-4] + "!!!!"  # invalid key that still looks like one
    with pytest.raises(KeyringError) as info:
        KeyringFileProvider(_keyring(tmp_path, secretish))
    assert KEK_1[:20] not in str(info.value)


def test_provider_repr_hides_keys(tmp_path: Path) -> None:
    provider = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1})))
    assert KEK_1 not in repr(provider)


# ---------------------------------------------------------------- wrapping


def test_wrap_uses_the_current_key_and_unwraps(tmp_path: Path) -> None:
    provider = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1, 2: KEK_2})))
    dek = envelope.new_data_key()
    wrapped = provider.wrap(dek)
    assert wrapped.kek_version == 2
    assert dek not in wrapped.ciphertext
    assert provider.unwrap(wrapped) == dek


def test_old_wraps_still_unwrap_after_a_new_key_is_added(tmp_path: Path) -> None:
    dek = envelope.new_data_key()
    old = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1}))).wrap(dek)
    both = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1, 2: KEK_2})))
    assert both.unwrap(old) == dek


def test_unwrap_with_a_retired_version_fails(tmp_path: Path) -> None:
    dek = envelope.new_data_key()
    old = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1}))).wrap(dek)
    retired = KeyringFileProvider(_keyring(tmp_path, format_keyring({2: KEK_2})))
    with pytest.raises(KeyringError, match="master key version 1 is not in the keyring"):
        retired.unwrap(old)


def test_unwrap_with_the_wrong_key_fails(tmp_path: Path) -> None:
    provider = KeyringFileProvider(_keyring(tmp_path, format_keyring({1: KEK_1})))
    forged = WrappedKey(ciphertext=b"gAAAAAnot-a-real-token", kek_version=1)
    with pytest.raises(KeyringError, match="cannot be unwrapped"):
        provider.unwrap(forged)


def test_named_providers_and_selection_by_environment(tmp_path: Path) -> None:
    path = _keyring(tmp_path, format_keyring({1: KEK_1}))
    dsn = tmp_path / "dsn"
    dsn.write_text("postgresql://u:p@h/db", encoding="utf-8")
    local = key_provider_for(Settings(meta_dsn_file=dsn, kek_file=path))
    staging = key_provider_for(Settings(meta_dsn_file=dsn, kek_file=path, env=Environment.STAGING))
    assert type(local) is LocalFileKeyProvider
    assert type(staging) is DockerSecretKeyProvider


# ---------------------------------------------------------------- envelope


def test_seal_and_open_round_trip() -> None:
    dek = envelope.new_data_key()
    token = secrets.token_hex(16)
    secret = SecretStr(token)
    ciphertext = envelope.seal_secret(dek, secret)
    assert token.encode() not in ciphertext
    assert envelope.open_secret(dek, ciphertext).get_secret_value() == secret.get_secret_value()


def test_open_with_another_key_fails() -> None:
    ciphertext = envelope.seal_secret(envelope.new_data_key(), SecretStr("pw"))
    with pytest.raises(envelope.DecryptionError):
        envelope.open_secret(envelope.new_data_key(), ciphertext)


def test_reseal_moves_ciphertext_to_the_new_key() -> None:
    old, new = envelope.new_data_key(), envelope.new_data_key()
    ciphertext = envelope.seal_secret(old, SecretStr("pw"))
    moved = envelope.reseal(new_dek=new, old_deks=(old,), ciphertext=ciphertext)
    assert envelope.open_secret(new, moved).get_secret_value() == "pw"
    with pytest.raises(envelope.DecryptionError):
        envelope.open_secret(old, moved)


def test_secrets_stay_masked_when_printed() -> None:
    dek = envelope.new_data_key()
    value = secrets.token_hex(8)
    opened = envelope.open_secret(dek, envelope.seal_secret(dek, SecretStr(value)))
    assert value not in repr(opened)
    assert value not in str(opened)
