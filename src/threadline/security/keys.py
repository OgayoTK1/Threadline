"""Master keys (KEKs) and the KeyProvider interface (TAD section 10).

A master key wraps each workspace's data encryption key (DEK). Master keys live in one
keyring file, the secret at ``TL_KEK_FILE`` (decided 24 Dec 2026), never in an
environment variable. Each non-empty line is ``<version>:<Fernet key>``; ``#`` starts a
comment. The highest version is current: new wraps use it, older versions stay readable
until every DEK is re-wrapped (``security.rotation``), then their line is removed.

    # /run/secrets/threadline_kek
    1:Zm9vYmFy...
    2:YmF6cXV4...      <- current

Errors name line numbers and versions, never key material.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken

from threadline.core.settings import Environment, Settings

DOCKER_SECRET_PATH = Path("/run/secrets/threadline_kek")


class KeyringError(RuntimeError):
    """The master-key keyring is missing, malformed, or lacks a needed version."""


@dataclass(frozen=True)
class WrappedKey:
    """A DEK encrypted by one master-key version, as stored in ``meta.data_keys``."""

    ciphertext: bytes
    kek_version: int

    def __repr__(self) -> str:  # never print key bytes, even wrapped ones
        return f"WrappedKey(kek_version={self.kek_version})"


class KeyProvider(Protocol):
    def wrap(self, dek: bytes) -> WrappedKey: ...
    def unwrap(self, wrapped: WrappedKey) -> bytes: ...
    def current_kek_version(self) -> int: ...


def generate_kek() -> str:
    """A new random master key in Fernet's URL-safe base64 form."""
    return Fernet.generate_key().decode("ascii")


def format_keyring(keys: dict[int, str]) -> str:
    """The keyring file text for ``{version: key}``."""
    return "".join(f"{version}:{key}\n" for version, key in sorted(keys.items()))


def _parse_keyring(text: str) -> dict[int, Fernet]:
    keys: dict[int, Fernet] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        version_text, sep, key = line.partition(":")
        if not sep:
            raise KeyringError(f"keyring line {number} is not 'version:key'")
        if not version_text.isdigit() or int(version_text) < 1:
            raise KeyringError(f"keyring line {number}: version must be a whole number >= 1")
        version = int(version_text)
        if version in keys:
            raise KeyringError(f"keyring line {number}: version {version} appears twice")
        try:
            keys[version] = Fernet(key.strip().encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            raise KeyringError(
                f"keyring line {number}: key for version {version} is not a valid Fernet key"
            ) from None
    if not keys:
        raise KeyringError("keyring holds no keys")
    return keys


class KeyringFileProvider:
    """KeyProvider backed by a keyring file, read once when constructed."""

    def __init__(self, path: Path) -> None:
        self._path = path
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            raise KeyringError(f"keyring file {path} cannot be read") from None
        self._keys = _parse_keyring(text)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(path={self._path!s}, versions={self.kek_versions()})"

    def kek_versions(self) -> tuple[int, ...]:
        return tuple(sorted(self._keys))

    def current_kek_version(self) -> int:
        return max(self._keys)

    def wrap(self, dek: bytes) -> WrappedKey:
        version = self.current_kek_version()
        return WrappedKey(ciphertext=self._keys[version].encrypt(dek), kek_version=version)

    def unwrap(self, wrapped: WrappedKey) -> bytes:
        fernet = self._keys.get(wrapped.kek_version)
        if fernet is None:
            raise KeyringError(f"master key version {wrapped.kek_version} is not in the keyring")
        try:
            return fernet.decrypt(wrapped.ciphertext)
        except InvalidToken:
            raise KeyringError(
                f"data key cannot be unwrapped with master key version {wrapped.kek_version}"
            ) from None


class LocalFileKeyProvider(KeyringFileProvider):
    """Local development: a keyring file outside the repository, git-ignored."""


class DockerSecretKeyProvider(KeyringFileProvider):
    """MVP deployment: the Docker secret mounted at /run/secrets/threadline_kek."""

    def __init__(self, path: Path = DOCKER_SECRET_PATH) -> None:
        super().__init__(path)


def key_provider_for(settings: Settings) -> KeyProvider:
    """The provider for this environment (TAD section 10, "Key provider")."""
    if settings.env is Environment.LOCAL:
        return LocalFileKeyProvider(settings.kek_file)
    return DockerSecretKeyProvider(settings.kek_file)
