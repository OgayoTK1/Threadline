"""Envelope encryption of credentials with a workspace data key (TAD section 10).

Pure functions: a DEK (a Fernet key) encrypts a secret; nothing here touches storage.
Plaintext secrets enter and leave only as ``SecretStr``, so they stay masked if printed.
"""

from __future__ import annotations

from collections.abc import Sequence

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from pydantic import SecretStr


class DecryptionError(RuntimeError):
    """A ciphertext does not decrypt with the given data key(s)."""


def new_data_key() -> bytes:
    """A new random workspace DEK."""
    return Fernet.generate_key()


def seal_secret(dek: bytes, secret: SecretStr) -> bytes:
    return Fernet(dek).encrypt(secret.get_secret_value().encode("utf-8"))


def open_secret(dek: bytes, ciphertext: bytes) -> SecretStr:
    try:
        return SecretStr(Fernet(dek).decrypt(ciphertext).decode("utf-8"))
    except InvalidToken:
        raise DecryptionError("credential does not decrypt with this data key") from None


def reseal(new_dek: bytes, old_deks: Sequence[bytes], ciphertext: bytes) -> bytes:
    """Re-encrypt under ``new_dek`` a ciphertext sealed by any of ``old_deks``.

    MultiFernet with the new key first decrypts with every key and encrypts with the new
    one (TAD section 10, workspace DEK rotation).
    """
    keys = MultiFernet([Fernet(new_dek), *(Fernet(k) for k in old_deks)])
    try:
        return keys.rotate(ciphertext)
    except InvalidToken:
        raise DecryptionError("credential does not decrypt with any old data key") from None
