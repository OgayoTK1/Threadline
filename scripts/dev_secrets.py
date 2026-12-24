"""Create local-development secret files for docker compose (Operations section 2).

Usage: ``uv run python scripts/dev_secrets.py``. Writes random values into ``secrets/``
(git-ignored). Existing files are kept, so re-running never changes a password that a
database volume already uses. Values are never printed.
"""

from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path

SECRETS_DIR = Path(__file__).resolve().parents[1] / "secrets"
META_DB = "threadline_meta"
DB_HOST = "postgres:5432"

# Database Design section 10: one login role per process; the migrator runs Alembic only.
META_ROLES = {
    "meta_dsn_migrator": "threadline_migrator",
    "meta_dsn_api": "threadline_api",
    "meta_dsn_runner": "threadline_runner",
    "meta_dsn_ai": "threadline_ai",
    "meta_dsn_jobs": "threadline_jobs",
}


def _password() -> str:
    return secrets.token_urlsafe(32)  # URL-safe, so it needs no escaping in a DSN


def _values() -> dict[str, str]:
    values = {
        # Master-key keyring (TAD section 10): one "version:key" line, version 1 current.
        "threadline_kek": "1:" + base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
        "threadline_jwt": secrets.token_urlsafe(48),  # HS256 key, 32+ random bytes
        "postgres_password": _password(),
    }
    for name, role in META_ROLES.items():
        values[name] = f"postgresql://{role}:{_password()}@{DB_HOST}/{META_DB}"
    return values


def _upgrade_kek_to_keyring(path: Path) -> None:
    """P0-02 wrote a bare key; P1-03 reads a keyring. Keep the key, add version 1."""
    if path.exists() and ":" not in path.read_text(encoding="utf-8"):
        key = path.read_text(encoding="utf-8").strip()
        path.write_text(f"1:{key}\n", encoding="utf-8")
        print("updated secrets/threadline_kek to the keyring format (same key, version 1)")


def main() -> None:
    SECRETS_DIR.mkdir(exist_ok=True)
    _upgrade_kek_to_keyring(SECRETS_DIR / "threadline_kek")
    for name, value in _values().items():
        path = SECRETS_DIR / name
        if path.exists():
            print(f"kept    secrets/{name}")
            continue
        path.write_text(value + "\n", encoding="utf-8")
        path.chmod(0o600)
        print(f"created secrets/{name}")


if __name__ == "__main__":
    main()
