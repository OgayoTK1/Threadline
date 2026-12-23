"""Process settings (Operations Specification section 2).

Every setting is a ``TL_*`` environment variable. Secrets are never environment
variables: a setting ending in ``_file`` holds the path of a file under ``/run/secrets``.

Only the metadata DSN is read here, because every process needs it to start. The master
key, JWT key and LLM key are read by the modules that use them (``security`` and ``ai``);
this module only checks at start-up that their files are present
(:func:`require_secret_files`), so a misconfigured process fails before doing any work.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, ValidationError
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ENV_PREFIX = "TL_"


class Environment(StrEnum):
    LOCAL = "local"
    STAGING = "staging"
    PRODUCTION = "production"


class SettingsError(RuntimeError):
    """Configuration is missing or invalid. The message names variables, never values."""


class SecretFileError(SettingsError):
    """A secret file is missing, unreadable or empty."""


def read_secret_file(path: Path) -> str:
    """Return the stripped contents of a secret file. Errors never include the value."""
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SecretFileError(f"secret file {path} cannot be read") from exc
    if not value:
        raise SecretFileError(f"secret file {path} is empty")
    return value


def _check_secret_file(path: Path) -> None:
    """Like :func:`read_secret_file`, without keeping the value."""
    try:
        with path.open("rb") as handle:
            has_content = bool(handle.read(1))
    except OSError as exc:
        raise SecretFileError(f"secret file {path} cannot be read") from exc
    if not has_content:
        raise SecretFileError(f"secret file {path} is empty")


def _split_csv(value: object) -> object:
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    return value


CsvTuple = Annotated[tuple[str, ...], NoDecode, BeforeValidator(_split_csv)]
CsvFloats = Annotated[tuple[float, ...], NoDecode, BeforeValidator(_split_csv)]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """Operations section 2. Field ``x`` is read from ``TL_X``."""

    model_config = SettingsConfigDict(env_prefix=ENV_PREFIX, frozen=True, extra="ignore")

    env: Environment = Environment.LOCAL
    meta_dsn_file: Path
    redis_url: str = "redis://redis:6379/0"
    data_dir: Path = Path("/data")
    kek_file: Path = Path("/run/secrets/threadline_kek")
    jwt_signing_key_file: Path = Path("/run/secrets/threadline_jwt")
    cors_origins: CsvTuple = ()  # empty = same origin only
    llm_provider: Literal["hosted", "ollama"] = "hosted"
    llm_api_key_file: Path | None = None  # required in worker-ai when provider is hosted
    llm_model: str | None = None  # chosen in Phase 2
    ollama_url: str = "http://ollama:11434"
    ollama_model: str | None = None  # chosen in Phase 2
    run_heartbeat_timeout_s: int = Field(300, gt=0)
    batch_retry_delays_s: CsvFloats = (2.0, 8.0, 32.0)
    upload_max_mb: int = Field(500, gt=0)
    profile_sample_rows: int = Field(100_000, gt=0)
    default_phone_region: str = Field("KE", pattern=r"^[A-Z]{2}$")  # ISO 3166-1 alpha-2
    log_level: LogLevel = "INFO"
    metrics_port: int = Field(9100, ge=1, le=65535)

    def meta_dsn(self) -> str:
        """libpq URI for this process's metadata database role."""
        return read_secret_file(self.meta_dsn_file)


def _env_name(field: str) -> str:
    return f"{ENV_PREFIX}{field.upper()}"


def load_settings() -> Settings:
    """Read and validate settings, failing with a message that names each bad variable.

    The metadata DSN file is checked here because every process needs it.
    """
    try:
        settings = Settings()  # type: ignore[call-arg]  # required values come from TL_* vars
    except ValidationError as exc:
        problems = []
        for error in exc.errors(include_input=False, include_url=False):
            field = str(error["loc"][0]) if error["loc"] else "?"
            reason = "required" if error["type"] == "missing" else error["msg"]
            problems.append(f"{_env_name(field)}: {reason}")
        raise SettingsError("invalid settings: " + "; ".join(problems)) from None
    require_secret_files(settings, "meta_dsn_file")
    return settings


SecretField = Literal["meta_dsn_file", "kek_file", "jwt_signing_key_file", "llm_api_key_file"]


def require_secret_files(settings: Settings, *fields: SecretField) -> None:
    """Fail at start-up unless each named secret file exists and is non-empty.

    Each process names the secrets it uses (Operations section 2, "Used by").
    """
    problems = []
    for field in fields:
        path: Path | None = getattr(settings, field)
        if path is None:
            problems.append(f"{_env_name(field)}: required")
            continue
        try:
            _check_secret_file(path)
        except SecretFileError as exc:
            problems.append(f"{_env_name(field)}: {exc}")
    if problems:
        raise SettingsError("invalid settings: " + "; ".join(problems))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings, loaded once."""
    return load_settings()


__all__ = [
    "Environment",
    "SecretFileError",
    "Settings",
    "SettingsError",
    "get_settings",
    "load_settings",
    "read_secret_file",
    "require_secret_files",
]
