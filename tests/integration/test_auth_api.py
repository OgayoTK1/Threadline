"""Auth and workspace endpoints against real PostgreSQL (P1-04; Contracts s12, TAD s10).

The API connects as the real threadline_api role, so the P1-02 grants are exercised too.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import create_async_engine

from tests.integration.conftest import MIGRATOR
from threadline.api.app import PUBLIC_ROUTES, build_app
from threadline.api.deps import AppContext
from threadline.db.urls import sqlalchemy_url
from threadline.security import passwords
from threadline.security.keys import KeyringFileProvider, format_keyring, generate_kek
from threadline.security.sessions import TokenSigner

pytestmark = pytest.mark.integration

ORIGIN = "https://testserver"


def _password() -> str:
    return secrets.token_urlsafe(18)  # random, 24 characters, never on the common list


def _email() -> str:
    return f"user-{secrets.token_hex(4)}@example.com"


@pytest.fixture
def api(meta: dict[str, str], tmp_path: Path) -> Iterator[TestClient]:
    keyring = tmp_path / "kek"
    keyring.write_text(format_keyring({1: generate_kek()}), encoding="utf-8")
    ctx = AppContext(
        engine=create_async_engine(sqlalchemy_url(meta["threadline_api"]), poolclass=pool.NullPool),
        signer=TokenSigner(secrets.token_bytes(32)),
        key_provider=KeyringFileProvider(keyring),
        allowed_origins=(ORIGIN,),
    )
    with TestClient(build_app({}, ctx), base_url=ORIGIN) as client:
        yield client


def _signer(api: TestClient) -> TokenSigner:
    """The app's own signer, to forge tokens the server would otherwise trust."""
    signer: TokenSigner = api.app.state.ctx.signer  # type: ignore[attr-defined]  # FastAPI app
    return signer


def _db(meta: dict[str, str]) -> psycopg.Connection[tuple[Any, ...]]:
    return psycopg.connect(meta[MIGRATOR], autocommit=True)


def _signup(api: TestClient, email: str | None = None) -> dict[str, Any]:
    password = _password()
    response = api.post(
        "/api/v1/auth/signup",
        json={"email": email or _email(), "password": password, "workspace_name": "Acme"},
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    body["password"] = password
    return body


def _bearer(body: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {body['token']['access_token']}"}


def _csrf(api: TestClient) -> dict[str, str]:
    return {"Origin": ORIGIN, "X-CSRF-Token": api.cookies.get("tl_csrf") or ""}


def _use_refresh(api: TestClient, token: str | None) -> None:
    """Make the client present ``token`` as its refresh cookie (as a thief would)."""
    jar = api.cookies.jar
    existing = [c for c in jar if c.name == "tl_refresh"]
    domain = existing[0].domain if existing else "testserver.local"
    for cookie in existing:
        jar.clear(cookie.domain, cookie.path, cookie.name)
    api.cookies.set("tl_refresh", token or "", domain=domain, path="/api/v1/auth")


def _use_csrf(api: TestClient, token: str | None) -> None:
    """Restore a CSRF cookie the server cleared, so a later call tests revocation alone."""
    for cookie in [c for c in api.cookies.jar if c.name == "tl_csrf"]:
        api.cookies.jar.clear(cookie.domain, cookie.path, cookie.name)
    api.cookies.set("tl_csrf", token or "", domain="testserver.local", path="/")


def _live_tokens(meta: dict[str, str], user_id: str) -> int:
    with _db(meta) as conn:
        row = conn.execute(
            "SELECT count(*) FROM meta.refresh_tokens WHERE user_id = %s AND revoked_at IS NULL",
            (user_id,),
        ).fetchone()
    return int(row[0]) if row else -1


# ---------------------------------------------------------------- sign-up


def test_signup_creates_workspace_admin_key_and_session(
    api: TestClient, meta: dict[str, str]
) -> None:
    body = _signup(api)
    assert body["workspace"]["name"] == "Acme"
    assert body["token"]["token_type"] == "bearer"  # noqa: S105  # OAuth type, not a secret
    assert api.cookies.get("tl_refresh")
    assert api.cookies.get("tl_csrf")
    with _db(meta) as conn:
        role = conn.execute(
            "SELECT role FROM meta.workspace_members WHERE user_id = %s", (body["user"]["user_id"],)
        ).fetchone()
        keys = conn.execute(
            "SELECT status FROM meta.data_keys WHERE workspace_id = %s",
            (body["workspace"]["workspace_id"],),
        ).fetchall()
        stored = conn.execute(
            "SELECT password_hash FROM meta.users WHERE id = %s", (body["user"]["user_id"],)
        ).fetchone()
    assert role == ("admin",)
    assert keys == [("active",)]
    assert stored is not None
    assert stored[0].startswith("$argon2id$")
    assert body["password"] not in stored[0]


def test_refresh_cookie_is_http_only_secure_strict(api: TestClient) -> None:
    response = api.post(
        "/api/v1/auth/signup",
        json={"email": _email(), "password": _password(), "workspace_name": "Acme"},
    )
    cookies = response.headers.get_list("set-cookie")
    refresh = next(c for c in cookies if c.startswith("tl_refresh="))
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/api/v1/auth"):
        assert flag.lower() in refresh.lower()
    csrf = next(c for c in cookies if c.startswith("tl_csrf="))
    assert "httponly" not in csrf.lower()  # the frontend must read it


def test_signup_with_a_taken_email(api: TestClient) -> None:
    email = _email()
    _signup(api, email)
    response = api.post(
        "/api/v1/auth/signup",
        json={"email": email.upper(), "password": _password(), "workspace_name": "Other"},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "email_taken"


def _too_short() -> str:
    return secrets.token_hex(3)  # 6 characters


def _too_common() -> str:
    return next(p for p in sorted(passwords.common_passwords()) if len(p) >= 12)


@pytest.mark.parametrize(
    ("make_password", "message"),
    [(_too_short, "at least 12 characters"), (_too_common, "too common")],
    ids=["too-short", "too-common"],
)
def test_signup_enforces_the_password_policy(
    api: TestClient, make_password: Callable[[], str], message: str
) -> None:
    password = make_password()
    response = api.post(
        "/api/v1/auth/signup",
        json={"email": _email(), "password": password, "workspace_name": "Acme"},
    )
    assert response.status_code == 422
    (field_error,) = response.json()["field_errors"]
    assert field_error[0] == "$.password"
    assert message in field_error[1]
    assert password not in response.text


# ---------------------------------------------------------------- login and the login limit


def test_login_succeeds_and_fails_alike_for_unknown_accounts(api: TestClient) -> None:
    body = _signup(api)
    email = body["user"]["email"]
    ok = api.post("/api/v1/auth/login", json={"email": email, "password": body["password"]})
    assert ok.status_code == 200
    assert ok.json()["access_token"]
    wrong = api.post("/api/v1/auth/login", json={"email": email, "password": _password()})
    unknown = api.post("/api/v1/auth/login", json={"email": _email(), "password": _password()})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]


def test_sixth_attempt_within_15_minutes_is_rate_limited(
    api: TestClient, meta: dict[str, str]
) -> None:
    body = _signup(api)
    email = body["user"]["email"]
    for _ in range(5):
        assert (
            api.post(
                "/api/v1/auth/login", json={"email": email, "password": _password()}
            ).status_code
            == 401
        )
    limited = api.post("/api/v1/auth/login", json={"email": email, "password": body["password"]})
    assert limited.status_code == 429
    assert limited.json()["code"] == "rate_limited"
    assert limited.headers["retry-after"] == "900"
    with _db(meta) as conn:  # the table holds hashes, never the email
        assert conn.execute("SELECT count(*) FROM meta.login_failures").fetchone() == (5,)
        hashed = conn.execute("SELECT email_sha256 FROM meta.login_failures LIMIT 1").fetchone()
    assert hashed is not None
    assert email.encode() not in bytes(hashed[0])


# ---------------------------------------------------------------- refresh rotation and reuse


def test_refresh_rotates_the_token(api: TestClient) -> None:
    _signup(api)
    first = api.cookies.get("tl_refresh")
    response = api.post("/api/v1/auth/refresh", headers=_csrf(api))
    assert response.status_code == 200
    assert response.json()["access_token"]
    assert api.cookies.get("tl_refresh") != first


def test_reusing_a_refresh_token_revokes_the_whole_family(
    api: TestClient, meta: dict[str, str]
) -> None:
    body = _signup(api)
    stolen = api.cookies.get("tl_refresh")
    assert api.post("/api/v1/auth/refresh", headers=_csrf(api)).status_code == 200
    newest = api.cookies.get("tl_refresh")

    _use_refresh(api, stolen)
    reuse = api.post("/api/v1/auth/refresh", headers=_csrf(api))
    assert reuse.status_code == 401

    # The family is gone: even the newest, never-used token no longer works.
    _use_refresh(api, newest)
    after = api.post("/api/v1/auth/refresh", headers=_csrf(api))
    assert after.status_code == 401
    with _db(meta) as conn:
        live = conn.execute(
            "SELECT count(*) FROM meta.refresh_tokens WHERE user_id = %s AND revoked_at IS NULL",
            (body["user"]["user_id"],),
        ).fetchone()
    assert live == (0,)


@pytest.mark.parametrize(
    "headers",
    [
        {"X-CSRF-Token": "wrong"},  # wrong token, right origin added below
        {},  # no CSRF header
        {"Origin": "https://evil.example"},  # foreign origin
        {"no-origin": "1"},  # no Origin at all
    ],
    ids=["wrong-token", "no-token", "foreign-origin", "no-origin"],
)
def test_refresh_requires_origin_and_csrf(api: TestClient, headers: dict[str, str]) -> None:
    _signup(api)
    sent = {"Origin": ORIGIN, **headers}
    if "no-origin" in headers:
        sent = {"X-CSRF-Token": api.cookies.get("tl_csrf") or ""}
    response = api.post("/api/v1/auth/refresh", headers=sent)
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


# ---------------------------------------------------------------- logout and password change


def test_logout_revokes_the_family(api: TestClient, meta: dict[str, str]) -> None:
    body = _signup(api)
    refresh_token, csrf = api.cookies.get("tl_refresh"), api.cookies.get("tl_csrf")
    response = api.post("/api/v1/auth/logout", headers={**_csrf(api), **_bearer(body)})
    assert response.status_code == 204
    assert _live_tokens(meta, body["user"]["user_id"]) == 0
    _use_refresh(api, refresh_token)
    _use_csrf(api, csrf)  # logout cleared it; restore it so only revocation can refuse
    again = api.post("/api/v1/auth/refresh", headers=_csrf(api))
    assert again.status_code == 401


def test_password_change_revokes_every_session(api: TestClient, meta: dict[str, str]) -> None:
    body = _signup(api)
    email = body["user"]["email"]
    api.post("/api/v1/auth/login", json={"email": email, "password": body["password"]})
    second_session, csrf = api.cookies.get("tl_refresh"), api.cookies.get("tl_csrf")
    assert _live_tokens(meta, body["user"]["user_id"]) == 2  # sign-up and login sessions
    new_password = _password()

    wrong = api.post(
        "/api/v1/auth/password",
        json={"current_password": _password(), "new_password": new_password},
        headers=_bearer(body),
    )
    assert wrong.status_code == 401
    changed = api.post(
        "/api/v1/auth/password",
        json={"current_password": body["password"], "new_password": new_password},
        headers=_bearer(body),
    )
    assert changed.status_code == 204
    assert _live_tokens(meta, body["user"]["user_id"]) == 0

    _use_refresh(api, second_session)
    _use_csrf(api, csrf)
    refresh = api.post("/api/v1/auth/refresh", headers=_csrf(api))
    assert refresh.status_code == 401
    old = api.post("/api/v1/auth/login", json={"email": email, "password": body["password"]})
    new = api.post("/api/v1/auth/login", json={"email": email, "password": new_password})
    assert (old.status_code, new.status_code) == (401, 200)


# ---------------------------------------------------------------- the workspace


def test_get_and_patch_the_own_workspace(api: TestClient) -> None:
    body = _signup(api)
    got = api.get("/api/v1/workspace", headers=_bearer(body))
    assert got.status_code == 200
    assert got.json()["workspace_id"] == body["workspace"]["workspace_id"]
    patched = api.patch(
        "/api/v1/workspace",
        json={"name": "Renamed", "llm_mode": "local"},
        headers=_bearer(body),
    )
    assert patched.status_code == 200
    assert (patched.json()["name"], patched.json()["llm_mode"]) == ("Renamed", "local")


@pytest.mark.parametrize(
    "patch", [{}, {"name": None}, {"quarantine_max_retention_days": 366}, {"name": ""}]
)
def test_invalid_workspace_patches(api: TestClient, patch: dict[str, Any]) -> None:
    body = _signup(api)
    response = api.patch("/api/v1/workspace", json=patch, headers=_bearer(body))
    assert response.status_code == 422


# ---------------------------------------------------------------- fail closed on every route


def _protected_routes(api: TestClient) -> list[tuple[str, str]]:
    # The OpenAPI document lists every served path and method, however routers nest.
    paths: dict[str, dict[str, Any]] = api.app.openapi()["paths"]  # type: ignore[attr-defined]
    routes = [(method.upper(), path) for path, ops in paths.items() for method in ops]
    protected = [r for r in routes if r not in PUBLIC_ROUTES]
    assert protected, "expected protected routes"
    return protected


def _call(api: TestClient, method: str, path: str, headers: dict[str, str]) -> int:
    return api.request(method, path, json={}, headers=headers).status_code


@pytest.mark.parametrize(
    "authorization",
    [None, "Bearer", "Bearer not-a-token", "Basic dXNlcjpwYXNz"],
    ids=["none", "empty", "garbage", "basic"],
)
def test_every_protected_route_needs_a_valid_token(
    api: TestClient, authorization: str | None
) -> None:
    headers = {"Authorization": authorization} if authorization else {}
    for method, path in _protected_routes(api):
        assert _call(api, method, path, headers) == 401, (method, path)


def test_tokens_signed_with_another_key_or_expired_are_refused(api: TestClient) -> None:
    body = _signup(api)
    user, workspace = body["user"]["user_id"], body["workspace"]["workspace_id"]
    foreign, _ = TokenSigner(secrets.token_bytes(32)).issue_access(user, workspace)
    expired, _ = _signer(api).issue_access(
        user, workspace, now=datetime.now(UTC) - timedelta(minutes=16)
    )
    for token in (foreign, expired):
        for method, path in _protected_routes(api):
            status = _call(api, method, path, {"Authorization": f"Bearer {token}"})
            assert status == 401, (method, path)


def test_a_token_naming_another_workspace_is_forbidden_everywhere(api: TestClient) -> None:
    alice, bob = _signup(api), _signup(api)
    forged, _ = _signer(api).issue_access(
        alice["user"]["user_id"], bob["workspace"]["workspace_id"]
    )
    for method, path in _protected_routes(api):
        status = _call(api, method, path, {"Authorization": f"Bearer {forged}"})
        assert status == 403, (method, path)
    # Bob's workspace is untouched.
    assert api.get("/api/v1/workspace", headers=_bearer(bob)).json()["name"] == "Acme"


def test_a_removed_member_is_locked_out_at_once(api: TestClient, meta: dict[str, str]) -> None:
    body = _signup(api)
    with _db(meta) as conn:
        conn.execute(
            "DELETE FROM meta.workspace_members WHERE user_id = %s", (body["user"]["user_id"],)
        )
    for method, path in _protected_routes(api):
        assert _call(api, method, path, _bearer(body)) == 403, (method, path)


def test_each_workspace_sees_and_changes_only_itself(api: TestClient) -> None:
    alice, bob = _signup(api), _signup(api)
    api.patch("/api/v1/workspace", json={"name": "Alice Ltd"}, headers=_bearer(alice))
    assert api.get("/api/v1/workspace", headers=_bearer(alice)).json()["name"] == "Alice Ltd"
    seen_by_bob = api.get("/api/v1/workspace", headers=_bearer(bob)).json()
    assert seen_by_bob["workspace_id"] == bob["workspace"]["workspace_id"]
    assert seen_by_bob["name"] == "Acme"
