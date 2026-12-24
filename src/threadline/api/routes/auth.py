"""Sign-up, login, refresh, logout and password change (Contracts section 12; TAD s10).

Cookies (TAD section 10):
* ``tl_refresh``: the opaque refresh token; httpOnly, Secure, SameSite=Strict, path
  /api/v1/auth, 14 days.
* ``tl_csrf``: the double-submit CSRF token; readable by the frontend, which echoes it
  in the ``X-CSRF-Token`` header on refresh and logout.

Refresh rotation: every refresh revokes the presented token and issues a new one in the
same family. Presenting an already revoked token is reuse: the whole family is revoked
and the caller must sign in again.
"""

from __future__ import annotations

import hmac
import os
from datetime import UTC, datetime, timedelta
from typing import Final

import anyio.to_thread
from fastapi import APIRouter, Request, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from threadline.api.deps import Context, Viewer
from threadline.api.errors import ApiError
from threadline.api.routes.workspace import workspace_view
from threadline.api.schemas import (
    AccessToken,
    LoginRequest,
    PasswordChangeRequest,
    SignupRequest,
    SignupResponse,
    UserView,
)
from threadline.contracts import ErrorCode
from threadline.core.ids import new_id
from threadline.core.logging import get_logger
from threadline.db import auth as repo
from threadline.security import passwords
from threadline.security.sessions import (
    REFRESH_TTL,
    email_fingerprint,
    hash_refresh_token,
    new_csrf_token,
    new_refresh_token,
)
from threadline.security.vault import CredentialVault

router = APIRouter(prefix="/auth", tags=["auth"])
log = get_logger(__name__)

REFRESH_COOKIE: Final = "tl_refresh"
REFRESH_COOKIE_PATH: Final = "/api/v1/auth"
CSRF_COOKIE: Final = "tl_csrf"
CSRF_HEADER: Final = "x-csrf-token"
LOGIN_FAILURE_LIMIT: Final = 5  # Contracts section 12: 5 failures per email per 15 minutes
LOGIN_FAILURE_WINDOW: Final = timedelta(minutes=15)

_BAD_LOGIN = "Email or password is wrong."
_SESSION_ENDED = "Your session has ended. Sign in again."


# ---------------------------------------------------------------- helpers


def _now() -> datetime:
    return datetime.now(UTC)


def _set_session_cookies(response: Response, refresh_token: str) -> None:
    max_age = int(REFRESH_TTL.total_seconds())
    response.set_cookie(
        REFRESH_COOKIE,
        refresh_token,
        max_age=max_age,
        path=REFRESH_COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="strict",
    )
    response.set_cookie(
        CSRF_COOKIE, new_csrf_token(), max_age=max_age, path="/", secure=True, samesite="strict"
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(
        REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, secure=True, httponly=True, samesite="strict"
    )
    response.delete_cookie(CSRF_COOKIE, path="/", secure=True, samesite="strict")


def _require_origin_and_csrf(request: Request, ctx: Context) -> None:
    """Double-submit CSRF check plus an Origin check (TAD section 10, "CSRF")."""
    origin = request.headers.get("origin")
    allowed = ctx.allowed_origins or (f"{request.url.scheme}://{request.url.netloc}",)
    if origin is None or origin not in allowed:
        raise ApiError(ErrorCode.FORBIDDEN, "Request origin is not allowed.")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    header = request.headers.get(CSRF_HEADER, "")
    if not cookie or not hmac.compare_digest(cookie, header):
        raise ApiError(ErrorCode.FORBIDDEN, "Missing or wrong CSRF token.")


async def _start_session(
    conn: AsyncConnection,
    ctx: Context,
    response: Response,
    *,
    user_id: str,
    workspace_id: str,
    family_id: str | None = None,
) -> tuple[AccessToken, str]:
    """Issue a refresh token (new family unless given) and an access token."""
    now = _now()
    token, token_hash = new_refresh_token()
    token_id = new_id()
    await repo.insert_refresh_token(
        conn,
        token_id=token_id,
        user_id=user_id,
        family_id=family_id or new_id(),
        token_hash=token_hash,
        issued_at=now,
        expires_at=now + REFRESH_TTL,
    )
    _set_session_cookies(response, token)
    access, expires_at = ctx.signer.issue_access(user_id, workspace_id, now)
    return AccessToken(access_token=access, expires_at=expires_at), token_id


def _password_field_error(exc: passwords.PasswordPolicyError, field: str) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_ERROR,
        "The password does not meet the policy.",
        field_errors=((f"$.{field}", str(exc)),),
    )


# ---------------------------------------------------------------- endpoints


@router.post("/signup", status_code=201)
async def signup(body: SignupRequest, ctx: Context, response: Response) -> SignupResponse:
    try:
        passwords.check_password_policy(body.password)
    except passwords.PasswordPolicyError as exc:
        raise _password_field_error(exc, "password") from None
    password_hash = await anyio.to_thread.run_sync(passwords.hash_password, body.password)
    user_id, workspace_id = new_id(), new_id()
    try:
        async with ctx.engine.begin() as conn:
            if await repo.find_user_by_email(conn, body.email) is not None:
                raise ApiError(ErrorCode.EMAIL_TAKEN, "An account with this email exists.")
            await repo.create_workspace(conn, workspace_id, body.workspace_name, os.urandom(32))
            await repo.create_user(conn, user_id, body.email, password_hash)
            await repo.add_member(conn, workspace_id, user_id, "admin")  # AD-24: one admin
            await conn.run_sync(
                lambda sync: CredentialVault(ctx.key_provider, sync).create_workspace_key(
                    workspace_id
                )
            )
            token, _ = await _start_session(
                conn, ctx, response, user_id=user_id, workspace_id=workspace_id
            )
            workspace = await repo.get_workspace(conn, workspace_id)
    except IntegrityError as exc:  # a concurrent sign-up took the email first
        if "uq_users_email" in str(exc.orig):
            raise ApiError(ErrorCode.EMAIL_TAKEN, "An account with this email exists.") from None
        raise
    if workspace is None:  # cannot happen inside the same transaction
        raise RuntimeError("workspace vanished during sign-up")
    log.info("signed_up", workspace_id=workspace_id, user_id=user_id)
    return SignupResponse(
        user=UserView(user_id=user_id, email=body.email),
        workspace=workspace_view(workspace),
        token=token,
    )


@router.post("/login")
async def login(body: LoginRequest, ctx: Context, response: Response) -> AccessToken:
    fingerprint = email_fingerprint(body.email)
    now = _now()
    async with ctx.engine.connect() as conn:
        failures = await repo.recent_login_failures(conn, fingerprint, now - LOGIN_FAILURE_WINDOW)
        user = await repo.find_user_by_email(conn, body.email)
        member = await repo.first_membership(conn, user.id) if user is not None else None
    if failures >= LOGIN_FAILURE_LIMIT:
        raise ApiError(
            ErrorCode.RATE_LIMITED,
            "Too many failed sign-ins. Try again later.",
            headers={"Retry-After": str(int(LOGIN_FAILURE_WINDOW.total_seconds()))},
        )
    # Verify against a dummy hash for unknown emails, so timing reveals nothing.
    stored = user.password_hash if user is not None else passwords.dummy_hash()
    valid = await anyio.to_thread.run_sync(passwords.verify_password, stored, body.password)
    if user is None or member is None or not valid:
        async with ctx.engine.begin() as conn:
            await repo.record_login_failure(conn, new_id(), fingerprint, now)
        raise ApiError(ErrorCode.AUTH_FAILED, _BAD_LOGIN)

    rehashed = None
    if passwords.needs_rehash(user.password_hash):
        rehashed = await anyio.to_thread.run_sync(passwords.hash_password, body.password)
    async with ctx.engine.begin() as conn:
        if rehashed is not None:
            await repo.set_password_hash(conn, user.id, rehashed)
        await repo.record_login(conn, user.id, now)
        token, _ = await _start_session(
            conn, ctx, response, user_id=user.id, workspace_id=member.workspace_id
        )
    log.info("logged_in", workspace_id=member.workspace_id, user_id=user.id)
    return token


@router.post("/refresh")
async def refresh(request: Request, ctx: Context, response: Response) -> AccessToken:
    _require_origin_and_csrf(request, ctx)
    presented = request.cookies.get(REFRESH_COOKIE)
    if not presented:
        raise ApiError(ErrorCode.AUTH_FAILED, _SESSION_ENDED)
    now = _now()
    token: AccessToken | None = None
    async with ctx.engine.begin() as conn:
        row = await repo.refresh_token_by_hash(conn, hash_refresh_token(presented))
        if row is None or row.expires_at <= now:
            outcome = "invalid"
        elif row.revoked_at is not None:
            # Reuse of a rotated-out token: someone else may hold the family. End it.
            revoked = await repo.revoke_family(conn, row.family_id, now)
            log.warning("refresh_token_reused", user_id=row.user_id, family_revoked=revoked)
            outcome = "reused"
        else:
            member = await repo.first_membership(conn, row.user_id)
            if member is None:
                outcome = "invalid"
            else:
                token, new_token_id = await _start_session(
                    conn,
                    ctx,
                    response,
                    user_id=row.user_id,
                    workspace_id=member.workspace_id,
                    family_id=row.family_id,
                )
                await repo.revoke_refresh_token(conn, row.id, now, replaced_by=new_token_id)
                outcome = "rotated"
    # Raised after the transaction commits, so a reuse's family revocation is kept.
    if outcome != "rotated" or token is None:
        raise ApiError(ErrorCode.AUTH_FAILED, _SESSION_ENDED)
    return token


@router.post("/logout", status_code=204)
async def logout(request: Request, ctx: Context, response: Response, principal: Viewer) -> None:
    _require_origin_and_csrf(request, ctx)
    presented = request.cookies.get(REFRESH_COOKIE)
    if presented:
        async with ctx.engine.begin() as conn:
            row = await repo.refresh_token_by_hash(conn, hash_refresh_token(presented))
            if row is not None and row.user_id == principal.user_id:
                await repo.revoke_family(conn, row.family_id, _now())
    _clear_session_cookies(response)


@router.post("/password", status_code=204)
async def change_password(
    body: PasswordChangeRequest, ctx: Context, response: Response, principal: Viewer
) -> None:
    async with ctx.engine.connect() as conn:
        user = await repo.find_user(conn, principal.user_id)
    if user is None:
        raise ApiError(ErrorCode.AUTH_FAILED, _SESSION_ENDED)
    valid = await anyio.to_thread.run_sync(
        passwords.verify_password, user.password_hash, body.current_password
    )
    if not valid:
        raise ApiError(ErrorCode.AUTH_FAILED, "The current password is wrong.")
    try:
        passwords.check_password_policy(body.new_password)
    except passwords.PasswordPolicyError as exc:
        raise _password_field_error(exc, "new_password") from None
    new_hash = await anyio.to_thread.run_sync(passwords.hash_password, body.new_password)
    async with ctx.engine.begin() as conn:
        await repo.set_password_hash(conn, user.id, new_hash)
        revoked = await repo.revoke_all_for_user(conn, user.id, _now())
    log.info("password_changed", workspace_id=principal.workspace_id, tokens_revoked=revoked)
    _clear_session_cookies(response)
