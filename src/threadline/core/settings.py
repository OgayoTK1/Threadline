"""Process settings (Operations Specification section 2).

Only the settings the P0-02 stack needs are defined here; P0-04 adds the rest of the
table. Secrets are never environment variables: a setting ending in ``_file`` holds the
path of a file under ``/run/secrets`` and the value is read from that file.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    LOCAL = "local"
    STAGING = "staging"
    PRODUCTION = "production"


class SecretFileError(RuntimeError):
    """A secret file named by a setting is missing, unreadable or empty."""


def read_secret_file(path: Path) -> str:
    """Return the stripped contents of a secret file, never echoing the value."""
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SecretFileError(f"secret file {path} cannot be read") from exc
    if not value:
        raise SecretFileError(f"secret file {path} is empty")
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TL_", frozen=True, extra="ignore")

    env: Environment = Environment.LOCAL
    meta_dsn_file: Path
    redis_url: str = "redis://redis:6379/0"
    log_level: str = "INFO"

    def meta_dsn(self) -> str:
        """libpq URI for this process's metadata database role."""
        return read_secret_file(self.meta_dsn_file)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    # pydantic-settings fills required fields from the environment at runtime.
    return Settings()  # type: ignore[call-arg]  # values come from TL_* variables
