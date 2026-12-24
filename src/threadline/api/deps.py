"""Shared API state and the authentication dependency (TAD section 10, "Access control").

Authentication fails closed: a request is served only if its bearer token is valid AND
the user is, right now, a member of the token's workspace. The role comes from the
database on every request, never from the token.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncEngine

from threadline.api.errors import ApiError
from threadline.contracts import ErrorCode
from threadline.core.files import FileStore
from threadline.db import auth as repo
from threadline.security.keys import KeyProvider
from threadline.security.sessions import AuthError, TokenSigner

ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


@dataclass(frozen=True)
class AppContext:
    engine: AsyncEngine
    signer: TokenSigner
    key_provider: KeyProvider
    allowed_origins: tuple[str, ...] = ()  # empty: same origin only (TL_CORS_ORIGINS)
    file_store: FileStore | None = None  # uploads; the API mounts /data (Execution s9)
    upload_max_bytes: int = 500 * 1024 * 1024  # TL_UPLOAD_MAX_MB


@dataclass(frozen=True)
class Principal:
    user_id: str
    workspace_id: str
    role: str


def context(request: Request) -> AppContext:
    ctx: AppContext = request.app.state.ctx
    return ctx


Context = Annotated[AppContext, Depends(context)]

_NOT_SIGNED_IN = "Sign in to continue."


async def current_principal(request: Request, ctx: Context) -> Principal:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError(
            ErrorCode.AUTH_FAILED, _NOT_SIGNED_IN, headers={"WWW-Authenticate": "Bearer"}
        )
    try:
        claims = ctx.signer.verify_access(token.strip())
    except AuthError:
        raise ApiError(
            ErrorCode.AUTH_FAILED, _NOT_SIGNED_IN, headers={"WWW-Authenticate": "Bearer"}
        ) from None
    async with ctx.engine.connect() as conn:
        member = await repo.membership(conn, claims.workspace_id, claims.user_id)
    if member is None:
        # A valid token for a workspace the user does not belong to (any more): fail closed.
        raise ApiError(ErrorCode.FORBIDDEN, "You do not have access to this workspace.")
    return Principal(user_id=member.user_id, workspace_id=member.workspace_id, role=member.role)


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]


def require_role(minimum: str) -> Callable[..., Coroutine[Any, Any, Principal]]:
    """A dependency that admits the principal only at ``minimum`` role or above."""
    needed = ROLE_RANK[minimum]

    async def check(principal: CurrentPrincipal) -> Principal:
        if ROLE_RANK.get(principal.role, -1) < needed:
            raise ApiError(ErrorCode.FORBIDDEN, "Your role does not allow this.")
        return principal

    return check


Viewer = Annotated[Principal, Depends(require_role("viewer"))]
Operator = Annotated[Principal, Depends(require_role("operator"))]
Admin = Annotated[Principal, Depends(require_role("admin"))]
