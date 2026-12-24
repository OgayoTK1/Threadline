"""Sessions: access tokens, refresh tokens and CSRF tokens (TAD section 10, "Sessions").

* Access token: a JWT signed with HS256 by the key in ``TL_JWT_SIGNING_KEY_FILE``, valid
  15 minutes, kept in memory by the frontend. It names the user and the workspace; the
  role is read from the database on every request, so a changed role applies at once.
* Refresh token: an opaque random value, valid 14 days (decided 24 Dec 2026). Only its
  SHA-256 hash is stored, with a family ID shared by every rotation of one sign-in.
* CSRF token: double-submit; a readable cookie that the client echoes in a header.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import jwt

from threadline.core.ids import new_id
from threadline.core.settings import read_secret_file

ACCESS_TTL: Final = timedelta(minutes=15)
REFRESH_TTL: Final = timedelta(days=14)
ALGORITHM: Final = "HS256"
ISSUER: Final = "threadline"
MIN_SIGNING_KEY_BYTES: Final = 32  # Operations section 2: 32+ random bytes


class AuthError(RuntimeError):
    """A token is missing, malformed, expired or forged. Never says which, to callers."""


@dataclass(frozen=True)
class AccessClaims:
    user_id: str
    workspace_id: str
    expires_at: datetime


class TokenSigner:
    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < MIN_SIGNING_KEY_BYTES:
            raise ValueError(f"JWT signing key must be at least {MIN_SIGNING_KEY_BYTES} bytes")
        self._key = signing_key

    def __repr__(self) -> str:
        return "TokenSigner(<key hidden>)"

    @classmethod
    def from_file(cls, path: Path) -> TokenSigner:
        return cls(read_secret_file(path).encode("utf-8"))

    def issue_access(
        self, user_id: str, workspace_id: str, now: datetime | None = None
    ) -> tuple[str, datetime]:
        issued = now or datetime.now(UTC)
        expires = issued + ACCESS_TTL
        claims = {
            "iss": ISSUER,
            "typ": "access",
            "sub": user_id,
            "wsp": workspace_id,
            "iat": int(issued.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": new_id(),
        }
        return jwt.encode(claims, self._key, algorithm=ALGORITHM), expires

    def verify_access(self, token: str) -> AccessClaims:
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=[ALGORITHM],  # never trust the token's own "alg"
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub", "iss"]},
            )
        except jwt.PyJWTError:
            raise AuthError("invalid access token") from None
        if claims.get("typ") != "access" or not isinstance(claims.get("wsp"), str):
            raise AuthError("invalid access token")
        return AccessClaims(
            user_id=str(claims["sub"]),
            workspace_id=str(claims["wsp"]),
            expires_at=datetime.fromtimestamp(int(claims["exp"]), tz=UTC),
        )


def new_refresh_token() -> tuple[str, bytes]:
    """A new opaque refresh token and the SHA-256 hash that is stored instead of it."""
    token = secrets.token_urlsafe(32)
    return token, hash_refresh_token(token)


def hash_refresh_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def email_fingerprint(email: str) -> bytes:
    """SHA-256 of the lowercased email: counts login failures without storing the email."""
    return hashlib.sha256(email.strip().lower().encode("utf-8")).digest()
