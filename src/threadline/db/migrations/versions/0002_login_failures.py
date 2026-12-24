"""Login failures, for the 5-per-15-minutes login limit (Core Data Contracts section 12).

Decided 24 Dec 2026: failures are counted in PostgreSQL, so both API workers share the
count and it survives restarts (AD-03: all durable state in PostgreSQL). Only a SHA-256
hash of the lowercased email is stored, so the table holds no personal data. Rows older
than the window are useless; the retention jobs (P3-09) delete them.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-24
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = """
CREATE TABLE meta.login_failures (
    id              uuid PRIMARY KEY,
    email_sha256    bytea NOT NULL CHECK (length(email_sha256) = 32),
    failed_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ix_login_failures_email_failed
    ON meta.login_failures (email_sha256, failed_at DESC);

GRANT SELECT, INSERT ON meta.login_failures TO threadline_api;
GRANT SELECT, DELETE ON meta.login_failures TO threadline_jobs;
"""

DOWNGRADE = """
DROP TABLE meta.login_failures;
"""


def _execute(sql: str) -> None:
    cursor = op.get_bind().connection.cursor()
    try:
        cursor.execute(sql)
    finally:
        cursor.close()


def upgrade() -> None:
    _execute(UPGRADE)


def downgrade() -> None:
    _execute(DOWNGRADE)
