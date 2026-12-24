"""Passwords, tokens and the problem format (P1-04; Contracts sections 10 and 12)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from threadline.api.app import build_app
from threadline.api.errors import HTTP_STATUS, ApiError
from threadline.contracts import ErrorCode
from threadline.security import passwords
from threadline.security.sessions import (
    AuthError,
    TokenSigner,
    email_fingerprint,
    hash_refresh_token,
    new_refresh_token,
)

STRONG = SecretStr(secrets.token_urlsafe(18))  # random, 24 characters, not a common password


# ---------------------------------------------------------------- passwords


def test_the_bundled_list_is_the_100k_list() -> None:
    # 99,840 lines; 97,746 remain once compared case-insensitively.
    assert len(passwords.common_passwords()) == 97_746
    assert "password" in passwords.common_passwords()


def test_a_long_uncommon_password_passes() -> None:
    passwords.check_password_policy(STRONG)


def test_short_passwords_are_rejected() -> None:
    with pytest.raises(passwords.PasswordPolicyError, match="at least 12 characters"):
        passwords.check_password_policy(SecretStr(secrets.token_hex(5)))


def test_overlong_passwords_are_rejected() -> None:
    with pytest.raises(passwords.PasswordPolicyError, match="at most 1024"):
        passwords.check_password_policy(SecretStr("x" * 1025))


def test_common_passwords_are_rejected_whatever_the_case() -> None:
    common = next(p for p in sorted(passwords.common_passwords()) if len(p) >= 12)
    with pytest.raises(passwords.PasswordPolicyError, match="too common"):
        passwords.check_password_policy(SecretStr(common.upper()))


def test_policy_errors_never_repeat_the_password() -> None:
    short = secrets.token_hex(3)
    with pytest.raises(passwords.PasswordPolicyError) as info:
        passwords.check_password_policy(SecretStr(short))
    assert short not in str(info.value)


def test_hash_is_argon2id_and_verifies() -> None:
    hashed = passwords.hash_password(STRONG)
    assert hashed.startswith("$argon2id$")
    assert passwords.verify_password(hashed, STRONG)
    assert not passwords.verify_password(hashed, SecretStr("something else entirely"))
    assert not passwords.verify_password("not-a-hash", STRONG)


# ---------------------------------------------------------------- tokens


def test_access_token_round_trip() -> None:
    signer = TokenSigner(secrets.token_bytes(32))
    token, expires = signer.issue_access("user-1", "ws-1")
    claims = signer.verify_access(token)
    assert (claims.user_id, claims.workspace_id) == ("user-1", "ws-1")
    assert timedelta(minutes=14) < expires - datetime.now(UTC) <= timedelta(minutes=15)


@pytest.mark.parametrize(
    "forge",
    [
        lambda key, token: token[:-4] + "AAAA",  # tampered signature
        lambda key, token: TokenSigner(secrets.token_bytes(32)).issue_access("u", "w")[0],
        lambda key, token: jwt.encode(
            {"sub": "u", "wsp": "w", "typ": "access", "iss": "threadline",
             "iat": 1, "exp": 4_102_444_800}, "", algorithm="none"
        ),  # unsigned
        lambda key, token: jwt.encode(
            {"sub": "u", "wsp": "w", "typ": "refresh", "iss": "threadline",
             "iat": 1, "exp": 4_102_444_800}, key, algorithm="HS256"
        ),  # wrong token type
        lambda key, token: "not.a.jwt",
    ],
    ids=["tampered", "other-key", "alg-none", "wrong-type", "garbage"],
)  # fmt: skip
def test_forged_or_damaged_tokens_are_rejected(forge: object) -> None:
    key = secrets.token_bytes(32)
    signer = TokenSigner(key)
    token, _ = signer.issue_access("user-1", "ws-1")
    with pytest.raises(AuthError):
        signer.verify_access(forge(key, token))  # type: ignore[operator]  # parametrized lambda


def test_expired_tokens_are_rejected() -> None:
    signer = TokenSigner(secrets.token_bytes(32))
    token, _ = signer.issue_access("u", "w", now=datetime.now(UTC) - timedelta(minutes=16))
    with pytest.raises(AuthError):
        signer.verify_access(token)


def test_signing_key_must_be_long_enough() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        TokenSigner(b"short")
    assert "key" not in repr(TokenSigner(secrets.token_bytes(32))).lower().replace(
        "<key hidden>", ""
    )


def test_refresh_tokens_are_stored_only_as_hashes() -> None:
    token, stored = new_refresh_token()
    assert len(stored) == 32
    assert token.encode() not in stored
    assert hash_refresh_token(token) == stored


def test_email_fingerprint_ignores_case_and_spaces() -> None:
    assert email_fingerprint(" Ann@Example.com ") == email_fingerprint("ann@example.com")


# ---------------------------------------------------------------- problem documents


def test_api_errors_need_a_catalogue_status() -> None:
    assert HTTP_STATUS[ErrorCode.EMAIL_TAKEN] == 409
    with pytest.raises(ValueError, match="no HTTP status"):
        ApiError(ErrorCode.SCHEMA_DRIFT, "pre-run checks never answer HTTP directly")


def test_unknown_route_is_a_not_found_problem() -> None:
    response = TestClient(build_app({})).get("/api/v1/nowhere")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json() == {
        "type": "/errors/not_found",
        "title": "Not found",
        "status": 404,
        "code": "not_found",
        "detail": "No such resource.",
        "field_errors": [],
    }


def test_validation_errors_name_fields_but_never_echo_values() -> None:
    sent = "secret-" + secrets.token_hex(6)
    response = TestClient(build_app({})).post(
        "/api/v1/auth/login", json={"email": "not-an-email", "password": sent, "extra": sent}
    )
    body = response.json()
    assert response.status_code == 422
    assert body["code"] == "validation_error"
    assert {path for path, _ in body["field_errors"]} == {"$.email", "$.extra"}
    assert sent not in response.text
