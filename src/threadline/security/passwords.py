"""Login passwords: Argon2id hashing and the password policy (Contracts section 12).

Policy: at least 12 characters, and not in SecLists' 100k most common passwords (the
NCSC list, decided 24 Dec 2026), compared case-insensitively. A 1,024-character upper
bound stops oversized inputs from burning CPU in the hasher.
"""

from __future__ import annotations

import gzip
import secrets
from functools import lru_cache
from importlib.resources import files

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from pydantic import SecretStr

MIN_LENGTH = 12
MAX_LENGTH = 1024
_COMMON_PASSWORDS_FILE = "common_passwords.txt.gz"

_hasher = PasswordHasher()  # argon2-cffi defaults: Argon2id, RFC 9106 low-memory profile


class PasswordPolicyError(ValueError):
    """The password breaks the policy. The message never repeats the password."""


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    data = files("threadline.security.data").joinpath(_COMMON_PASSWORDS_FILE).read_bytes()
    lines = gzip.decompress(data).decode("utf-8").splitlines()
    return frozenset(line.strip().lower() for line in lines if line.strip())


def check_password_policy(password: SecretStr) -> None:
    value = password.get_secret_value()
    if len(value) < MIN_LENGTH:
        raise PasswordPolicyError(f"password must be at least {MIN_LENGTH} characters")
    if len(value) > MAX_LENGTH:
        raise PasswordPolicyError(f"password must be at most {MAX_LENGTH} characters")
    if value.lower() in common_passwords():
        raise PasswordPolicyError("password is too common; choose another")


def hash_password(password: SecretStr) -> str:
    return _hasher.hash(password.get_secret_value())


def verify_password(password_hash: str, password: SecretStr) -> bool:
    try:
        return _hasher.verify(password_hash, password.get_secret_value())
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


@lru_cache(maxsize=1)
def dummy_hash() -> str:
    """A hash to verify against when the email is unknown, so a login takes the same
    time whether or not the account exists. Its password is random and never kept."""
    return _hasher.hash(secrets.token_urlsafe(32))
