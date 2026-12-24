"""Repository for users, workspaces, memberships, refresh tokens and login failures.

Async (the API uses async SQLAlchemy, TAD section 1). Every function runs on the caller's
connection and never commits. Workspace-level functions take the workspace_id and filter
on it, so a caller can only ever read or change its own workspace (TAD section 10).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

# ---------------------------------------------------------------- rows


@dataclass(frozen=True)
class UserRow:
    id: str
    email: str
    password_hash: str

    def __repr__(self) -> str:  # keep the password hash out of logs and tracebacks
        return f"UserRow(id={self.id}, email=<hidden>)"


@dataclass(frozen=True)
class MembershipRow:
    workspace_id: str
    user_id: str
    role: str


@dataclass(frozen=True)
class RefreshTokenRow:
    id: str
    user_id: str
    family_id: str
    expires_at: datetime
    revoked_at: datetime | None


@dataclass(frozen=True)
class WorkspaceRow:
    id: str
    name: str
    llm_mode: str
    quarantine_max_retention_days: int
    created_at: datetime


# ---------------------------------------------------------------- workspaces and users


async def create_workspace(
    conn: AsyncConnection, workspace_id: str, name: str, pii_hash_salt: bytes
) -> None:
    await conn.execute(
        text("INSERT INTO meta.workspaces (id, name, pii_hash_salt) VALUES (:id, :name, :salt)"),
        {"id": workspace_id, "name": name, "salt": pii_hash_salt},
    )


async def create_user(conn: AsyncConnection, user_id: str, email: str, password_hash: str) -> None:
    await conn.execute(
        text("INSERT INTO meta.users (id, email, password_hash) VALUES (:id, :email, :hash)"),
        {"id": user_id, "email": email, "hash": password_hash},
    )


async def add_member(conn: AsyncConnection, workspace_id: str, user_id: str, role: str) -> None:
    await conn.execute(
        text(
            "INSERT INTO meta.workspace_members (workspace_id, user_id, role) "
            "VALUES (:ws, :user, :role)"
        ),
        {"ws": workspace_id, "user": user_id, "role": role},
    )


def _user(row: Any) -> UserRow:
    return UserRow(id=str(row[0]), email=str(row[1]), password_hash=str(row[2]))


async def find_user_by_email(conn: AsyncConnection, email: str) -> UserRow | None:
    row = (
        await conn.execute(
            text("SELECT id, email, password_hash FROM meta.users WHERE email = :email"),
            {"email": email},
        )
    ).first()
    return _user(row) if row is not None else None


async def find_user(conn: AsyncConnection, user_id: str) -> UserRow | None:
    row = (
        await conn.execute(
            text("SELECT id, email, password_hash FROM meta.users WHERE id = :id"),
            {"id": user_id},
        )
    ).first()
    return _user(row) if row is not None else None


async def set_password_hash(conn: AsyncConnection, user_id: str, password_hash: str) -> None:
    await conn.execute(
        text("UPDATE meta.users SET password_hash = :hash WHERE id = :id"),
        {"hash": password_hash, "id": user_id},
    )


async def record_login(conn: AsyncConnection, user_id: str, at: datetime) -> None:
    await conn.execute(
        text("UPDATE meta.users SET last_login_at = :at WHERE id = :id"), {"at": at, "id": user_id}
    )


async def first_membership(conn: AsyncConnection, user_id: str) -> MembershipRow | None:
    """The user's workspace. In the MVP a user belongs to exactly one (AD-24)."""
    row = (
        await conn.execute(
            text(
                "SELECT workspace_id, user_id, role FROM meta.workspace_members "
                "WHERE user_id = :user ORDER BY created_at LIMIT 1"
            ),
            {"user": user_id},
        )
    ).first()
    return MembershipRow(str(row[0]), str(row[1]), str(row[2])) if row is not None else None


async def membership(
    conn: AsyncConnection, workspace_id: str, user_id: str
) -> MembershipRow | None:
    row = (
        await conn.execute(
            text(
                "SELECT workspace_id, user_id, role FROM meta.workspace_members "
                "WHERE workspace_id = :ws AND user_id = :user"
            ),
            {"ws": workspace_id, "user": user_id},
        )
    ).first()
    return MembershipRow(str(row[0]), str(row[1]), str(row[2])) if row is not None else None


_WORKSPACE_COLUMNS = "id, name, llm_mode, quarantine_max_retention_days, created_at"


def _workspace(row: Any) -> WorkspaceRow:
    return WorkspaceRow(
        id=str(row[0]),
        name=str(row[1]),
        llm_mode=str(row[2]),
        quarantine_max_retention_days=int(row[3]),
        created_at=row[4],
    )


async def get_workspace(conn: AsyncConnection, workspace_id: str) -> WorkspaceRow | None:
    row = (
        await conn.execute(
            text(f"SELECT {_WORKSPACE_COLUMNS} FROM meta.workspaces WHERE id = :ws"),  # noqa: S608  # constant column list
            {"ws": workspace_id},
        )
    ).first()
    return _workspace(row) if row is not None else None


_PATCHABLE = frozenset({"name", "llm_mode", "quarantine_max_retention_days"})


async def update_workspace(
    conn: AsyncConnection, workspace_id: str, changes: dict[str, object]
) -> WorkspaceRow | None:
    unknown = set(changes) - _PATCHABLE
    if unknown or not changes:
        raise ValueError(f"not patchable workspace fields: {sorted(unknown)}")
    assignments = ", ".join(f"{column} = :{column}" for column in sorted(changes))
    row = (
        await conn.execute(
            text(
                f"UPDATE meta.workspaces SET {assignments} WHERE id = :ws "  # noqa: S608  # columns from _PATCHABLE
                f"RETURNING {_WORKSPACE_COLUMNS}"
            ),
            {**changes, "ws": workspace_id},
        )
    ).first()
    return _workspace(row) if row is not None else None


# ---------------------------------------------------------------- refresh tokens


async def insert_refresh_token(
    conn: AsyncConnection,
    *,
    token_id: str,
    user_id: str,
    family_id: str,
    token_hash: bytes,
    issued_at: datetime,
    expires_at: datetime,
) -> None:
    await conn.execute(
        text(
            "INSERT INTO meta.refresh_tokens "
            "(id, user_id, family_id, token_hash, issued_at, expires_at) "
            "VALUES (:id, :user, :family, :hash, :issued, :expires)"
        ),
        {
            "id": token_id,
            "user": user_id,
            "family": family_id,
            "hash": token_hash,
            "issued": issued_at,
            "expires": expires_at,
        },
    )


async def refresh_token_by_hash(conn: AsyncConnection, token_hash: bytes) -> RefreshTokenRow | None:
    """Locks the row, so two concurrent refreshes with one token cannot both succeed."""
    row = (
        await conn.execute(
            text(
                "SELECT id, user_id, family_id, expires_at, revoked_at FROM meta.refresh_tokens "
                "WHERE token_hash = :hash FOR UPDATE"
            ),
            {"hash": token_hash},
        )
    ).first()
    if row is None:
        return None
    return RefreshTokenRow(str(row[0]), str(row[1]), str(row[2]), row[3], row[4])


async def revoke_refresh_token(
    conn: AsyncConnection, token_id: str, at: datetime, replaced_by: str | None
) -> None:
    await conn.execute(
        text(
            "UPDATE meta.refresh_tokens SET revoked_at = :at, replaced_by = :replaced "
            "WHERE id = :id AND revoked_at IS NULL"
        ),
        {"at": at, "replaced": replaced_by, "id": token_id},
    )


async def revoke_family(conn: AsyncConnection, family_id: str, at: datetime) -> int:
    result = await conn.execute(
        text(
            "UPDATE meta.refresh_tokens SET revoked_at = :at "
            "WHERE family_id = :family AND revoked_at IS NULL"
        ),
        {"at": at, "family": family_id},
    )
    return int(result.rowcount)


async def revoke_all_for_user(conn: AsyncConnection, user_id: str, at: datetime) -> int:
    result = await conn.execute(
        text(
            "UPDATE meta.refresh_tokens SET revoked_at = :at "
            "WHERE user_id = :user AND revoked_at IS NULL"
        ),
        {"at": at, "user": user_id},
    )
    return int(result.rowcount)


# ---------------------------------------------------------------- login failures


async def record_login_failure(
    conn: AsyncConnection, failure_id: str, email_sha256: bytes, at: datetime
) -> None:
    await conn.execute(
        text(
            "INSERT INTO meta.login_failures (id, email_sha256, failed_at) VALUES (:id, :hash, :at)"
        ),
        {"id": failure_id, "hash": email_sha256, "at": at},
    )


async def recent_login_failures(conn: AsyncConnection, email_sha256: bytes, since: datetime) -> int:
    count = (
        await conn.execute(
            text(
                "SELECT count(*) FROM meta.login_failures "
                "WHERE email_sha256 = :hash AND failed_at > :since"
            ),
            {"hash": email_sha256, "since": since},
        )
    ).scalar_one()
    return int(count)
