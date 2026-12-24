"""API request and response models (Core Data Contracts sections 10 and 12).

API schemas, not domain contracts: this is the only place, besides ``security``, where
credential fields (SecretStr) exist. Responses reuse domain contracts where safe.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal, Self

from pydantic import Field, SecretStr, field_validator, model_validator

from threadline.contracts import Contract, Id, Utc
from threadline.security.passwords import MAX_LENGTH

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ---------------------------------------------------------------- errors and lists


class Problem(Contract):
    """RFC 9457 problem details, extended with a stable code (Contracts section 10)."""

    type: str  # "/errors/{code}" (relative URI)
    title: str
    status: int
    code: str  # stable, from the ErrorCode catalogue
    detail: str  # never contains secrets or row values
    run_id: Id | None = None
    task_id: Id | None = None
    field_errors: tuple[tuple[str, str], ...] = ()  # (json_path, message) for 422


class Page[T](Contract):
    items: tuple[T, ...]
    next_cursor: str | None  # opaque; keyset pagination


# ---------------------------------------------------------------- auth requests


def _email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not _EMAIL.match(email):
        raise ValueError("must be an email address")
    return email


Password = SecretStr  # length and commonness are checked by security.passwords


class SignupRequest(Contract):
    email: str
    password: Password = Field(max_length=MAX_LENGTH)
    workspace_name: str = Field(min_length=1, max_length=120)

    @field_validator("email")
    @classmethod
    def _valid_email(cls, value: str) -> str:
        return _email(value)


class LoginRequest(Contract):
    email: str
    password: Password = Field(max_length=MAX_LENGTH)

    @field_validator("email")
    @classmethod
    def _valid_email(cls, value: str) -> str:
        return _email(value)


class PasswordChangeRequest(Contract):
    current_password: Password = Field(max_length=MAX_LENGTH)
    new_password: Password = Field(max_length=MAX_LENGTH)


# ---------------------------------------------------------------- auth responses


class AccessToken(Contract):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105  # OAuth token type, not a secret
    expires_at: Utc


class UserView(Contract):
    user_id: Id
    email: str


class WorkspaceView(Contract):
    workspace_id: Id
    name: str
    llm_mode: Literal["hosted", "local"]
    quarantine_max_retention_days: int
    created_at: datetime


class SignupResponse(Contract):
    user: UserView
    workspace: WorkspaceView
    token: AccessToken


# ---------------------------------------------------------------- uploads


class UploadView(Contract):
    """201 response of POST /uploads (Contracts section 12)."""

    upload_id: Id
    filename: str
    size_bytes: int
    sha256: str


# ---------------------------------------------------------------- workspace


class WorkspacePatch(Contract):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    llm_mode: Literal["hosted", "local"] | None = None
    quarantine_max_retention_days: int | None = Field(default=None, ge=1, le=365)

    @model_validator(mode="after")
    def _something_to_change(self) -> Self:
        if not self.model_fields_set or all(
            getattr(self, name) is None for name in self.model_fields_set
        ):
            raise ValueError("give at least one of name, llm_mode, quarantine_max_retention_days")
        return self

    def changes(self) -> dict[str, object]:
        return {
            name: getattr(self, name)
            for name in self.model_fields_set
            if getattr(self, name) is not None
        }
