"""Alembic revision 0001 against real PostgreSQL 16 (P1-02; Database Design sections 3-10)."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import psycopg
import pytest
from psycopg import errors

from tests.contracts import factories as f
from tests.integration.conftest import MIGRATOR, role_dsn, run_alembic
from threadline.contracts import FieldMetadata
from threadline.core.ids import new_id

pytestmark = pytest.mark.integration

EXPECTED_TABLES = {
    # identity and security (section 3)
    "workspaces", "users", "workspace_members", "refresh_tokens", "data_keys",
    # connections, uploads and profiles (section 4)
    "connections", "uploads", "source_profiles", "sensitive_fields",
    # drafts, pipelines, configs and AI traces (section 5)
    "pipelines", "mapping_drafts", "config_versions", "ai_traces",
    # runs, batches, metrics and tasks (section 6)
    "runs", "run_attempts", "run_batches", "run_stage_metrics", "async_tasks", "system_heartbeats",
}  # fmt: skip


# fixtures


@pytest.fixture
def meta(postgres_dsn: str, empty_meta_database: str) -> dict[str, str]:
    """A database migrated to head; returns a DSN per role."""
    run_alembic(postgres_dsn, empty_meta_database, "head")
    roles = (MIGRATOR, "threadline_api", "threadline_runner", "threadline_ai", "threadline_jobs")
    return {role: role_dsn(postgres_dsn, role, empty_meta_database) for role in roles}


def _connect(dsn: str) -> psycopg.Connection[tuple[Any, ...]]:
    return psycopg.connect(dsn, autocommit=True)


def _seed(conn: psycopg.Connection[tuple[Any, ...]]) -> dict[str, str]:
    """A workspace with a CSV source, a destination, a profile, a pipeline, a draft and one
    approved config version. Inserted as the migrator, which owns every table."""
    ids = {
        k: new_id() for k in ("ws", "user", "dk", "src", "dst", "profile", "pipe", "draft", "cfg")
    }
    profile = f.source_profile(
        profile_id=ids["profile"],
        columns=(
            f.column_profile(),  # customer.phone: PII, real min/max values
            f.column_profile(
                path="created_at",
                field_type="timestamp",
                min_value="2021-01-01T00:00:00Z",
                max_value="2027-02-10T09:00:00Z",
                format_pattern="YYYY-MM-DDTHH:MM:SSZ",
                pii_kind=None,
                min_length=20,
                max_length=20,
            ),
            f.column_profile(
                path="note", pii_kind=None, user_marked_sensitive=False, format_pattern=None
            ),
        ),
    )
    stmts: list[tuple[str, tuple[Any, ...]]] = [
        ("INSERT INTO meta.workspaces (id, name, pii_hash_salt) VALUES (%s, 'Acme', %s)",
         (ids["ws"], os.urandom(32))),
        ("INSERT INTO meta.users (id, email, password_hash) VALUES (%s, %s, 'argon2id$x')",
         (ids["user"], f"{ids['user']}@example.com")),
        ("INSERT INTO meta.workspace_members (workspace_id, user_id) VALUES (%s, %s)",
         (ids["ws"], ids["user"])),
        ("INSERT INTO meta.data_keys (id, workspace_id, wrapped_dek, kek_version) "
         "VALUES (%s, %s, '\\x01', 1)", (ids["dk"], ids["ws"])),
        ("INSERT INTO meta.connections (id, workspace_id, role, kind, name, source_instance_id, "
         "settings) VALUES (%s, %s, 'source', 'csv', 'Orders CSV', 'shop_a', '{}')",
         (ids["src"], ids["ws"])),
        ("INSERT INTO meta.connections (id, workspace_id, role, kind, name, settings, ciphertext, "
         "data_key_id, key_version) VALUES (%s, %s, 'destination', 'postgres', 'Warehouse', '{}', "
         "'\\x02', %s, 1)", (ids["dst"], ids["ws"], ids["dk"])),
        ("INSERT INTO meta.source_profiles (id, workspace_id, connection_id, schema_hash, "
         "source_schema, profile, sampled_rows, profiled_at) "
         "VALUES (%s, %s, %s, %s, %s, %s, 2000, now())",
         (ids["profile"], ids["ws"], ids["src"], "ab" * 32,
          f.source_schema().model_dump_json(), profile.model_dump_json())),
        ("INSERT INTO meta.sensitive_fields (workspace_id, connection_id, stream_id, path, "
         "marked_by) "
         "VALUES (%s, %s, 'orders', 'note', %s)", (ids["ws"], ids["src"], ids["user"])),
        ("INSERT INTO meta.pipelines (id, workspace_id, name, source_connection_id, "
         "destination_connection_id) VALUES (%s, %s, 'Orders', %s, %s)",
         (ids["pipe"], ids["ws"], ids["src"], ids["dst"])),
        ("INSERT INTO meta.mapping_drafts (id, workspace_id, pipeline_id, based_on_profile_id, "
         "destination_mode, config, created_by) VALUES (%s, %s, %s, %s, 'proposed', '{}', %s)",
         (ids["draft"], ids["ws"], ids["pipe"], ids["profile"], ids["user"])),
    ]  # fmt: skip
    for statement, params in stmts:
        conn.execute(statement, params)
    _insert_config_version(conn, ids, ids["cfg"], version=1)
    return ids


def _insert_config_version(
    conn: psycopg.Connection[tuple[Any, ...]], ids: dict[str, str], cfg_id: str, version: int
) -> None:
    doc = json.dumps({"schema_version": 2, "version": version})
    conn.execute(
        "INSERT INTO meta.config_versions (id, workspace_id, pipeline_id, version, schema_version, "
        "doc, doc_sha256, state, source_profile_id, draft_id, approved_by) "
        "VALUES (%s, %s, %s, %s, 2, %s, %s, 'approved', %s, %s, %s)",
        (cfg_id, ids["ws"], ids["pipe"], version, doc, hashlib.sha256(doc.encode()).hexdigest(),
         ids["profile"], ids["draft"], ids["user"]),
    )  # fmt: skip


def _insert_run(
    conn: psycopg.Connection[tuple[Any, ...]], ids: dict[str, str], state: str = "queued"
) -> str:
    run_id = new_id()
    window = f.file_snapshot_window(window_id=new_id())
    if state == "skipped":
        conn.execute(
            "INSERT INTO meta.runs (id, workspace_id, pipeline_id, config_version_id, trigger, "
            "state, state_reason) VALUES (%s, %s, %s, %s, 'manual', 'skipped', 'run_locked')",
            (run_id, ids["ws"], ids["pipe"], ids["cfg"]),
        )
    else:
        conn.execute(
            "INSERT INTO meta.runs (id, workspace_id, pipeline_id, config_version_id, trigger, "
            "state, window_id, window_kind, window_end, window_doc) "
            "VALUES (%s, %s, %s, %s, 'manual', %s, %s, 'file_snapshot', now(), %s)",
            (run_id, ids["ws"], ids["pipe"], ids["cfg"], state, window.window_id,
             window.model_dump_json()),
        )  # fmt: skip
    return run_id


def _set_run(
    conn: psycopg.Connection[tuple[Any, ...]], run_id: str, state: str, **extra: Any
) -> None:
    reason = "worker_lost" if state in {"failed", "blocked"} else None
    sets = ["state = %s", "state_reason = %s"] + [f"{column} = %s" for column in extra]
    conn.execute(
        f"UPDATE meta.runs SET {', '.join(sets)} WHERE id = %s",  # noqa: S608  # column names are test literals
        (state, reason, *extra.values(), run_id),
    )


# upgrade and downgrade


def test_upgrade_creates_every_metadata_table(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'meta' AND table_type = 'BASE TABLE'"
            )
        }
        views = {
            row[0]
            for row in conn.execute(
                "SELECT table_name FROM information_schema.views WHERE table_schema = 'meta'"
            )
        }
    assert tables == EXPECTED_TABLES
    assert views == {"ai_draft_inputs"}


def test_upgrade_then_downgrade_base_then_upgrade_again(
    postgres_dsn: str, empty_meta_database: str
) -> None:
    run_alembic(postgres_dsn, empty_meta_database, "head")
    run_alembic(postgres_dsn, empty_meta_database, "base", downgrade=True)
    with _connect(role_dsn(postgres_dsn, MIGRATOR, empty_meta_database)) as conn:
        schema = conn.execute("SELECT 1 FROM pg_namespace WHERE nspname = 'meta'").fetchone()
        version = conn.execute("SELECT count(*) FROM public.alembic_version").fetchone()
    assert schema is None
    assert version == (0,)
    run_alembic(postgres_dsn, empty_meta_database, "head")  # repeatable after a downgrade


# rule 1: approved configs


def test_approved_config_document_cannot_be_updated(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        with pytest.raises(psycopg.Error) as info:
            conn.execute(
                "UPDATE meta.config_versions SET doc = '{\"tampered\": true}' WHERE id = %s",
                (ids["cfg"],),
            )
    assert info.value.sqlstate == "TL001"


def test_approved_config_cannot_be_deleted(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        with pytest.raises(psycopg.Error) as info:
            conn.execute("DELETE FROM meta.config_versions WHERE id = %s", (ids["cfg"],))
    assert info.value.sqlstate == "TL001"


def test_config_state_moves_only_along_allowed_transitions(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        conn.execute(
            "UPDATE meta.config_versions SET state = 'active' WHERE id = %s", (ids["cfg"],)
        )
        with pytest.raises(psycopg.Error) as info:
            conn.execute(
                "UPDATE meta.config_versions SET state = 'approved' WHERE id = %s", (ids["cfg"],)
            )
    assert info.value.sqlstate == "TL002"


def test_one_active_config_version_per_pipeline(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        second = new_id()
        _insert_config_version(conn, ids, second, version=2)
        conn.execute(
            "UPDATE meta.config_versions SET state = 'active' WHERE id = %s", (ids["cfg"],)
        )
        with pytest.raises(errors.UniqueViolation, match="uq_config_versions_one_active"):
            conn.execute(
                "UPDATE meta.config_versions SET state = 'active' WHERE id = %s", (second,)
            )


def test_no_runtime_role_may_delete_config_versions(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
    for role in ("threadline_api", "threadline_runner", "threadline_ai", "threadline_jobs"):
        with _connect(meta[role]) as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute("DELETE FROM meta.config_versions WHERE id = %s", (ids["cfg"],))


# rule 2: source identity


def test_source_instance_id_cannot_change(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        conn.execute("UPDATE meta.connections SET name = 'Renamed' WHERE id = %s", (ids["src"],))
        with pytest.raises(psycopg.Error) as info:
            conn.execute(
                "UPDATE meta.connections SET source_instance_id = 'shop_b' WHERE id = %s",
                (ids["src"],),
            )
    assert info.value.sqlstate == "TL003"


#  rule 4: run transitions


def test_valid_run_lifecycle_with_resume(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids)
        _set_run(conn, run_id, "running")
        _set_run(conn, run_id, "failed")
        _set_run(conn, run_id, "queued", attempt=2)  # resume: attempt + 1
        _set_run(conn, run_id, "running")
        _set_run(conn, run_id, "succeeded")


@pytest.mark.parametrize(
    ("path", "bad"),
    [
        ((), "succeeded"),  # queued -> succeeded
        ((), "blocked"),  # queued -> blocked (removed by DB-12)
        (("running", "failed"), "running"),  # failed -> running (removed by DB-12)
        (("running", "succeeded"), "running"),  # a final state never changes
        (("running", "cancelled"), "queued"),
    ],
)
def test_invalid_run_transition_is_rejected(
    meta: dict[str, str], path: tuple[str, ...], bad: str
) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids)
        for state in path:
            _set_run(conn, run_id, state)
        with pytest.raises(psycopg.Error) as info:
            _set_run(conn, run_id, bad)
    assert info.value.sqlstate == "TL004"


def test_skipped_run_never_changes(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids, state="skipped")
        with pytest.raises(psycopg.Error) as info:
            _set_run(conn, run_id, "queued")
    assert info.value.sqlstate == "TL004"


def test_resume_must_increment_attempt(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids)
        _set_run(conn, run_id, "running")
        _set_run(conn, run_id, "failed")
        with pytest.raises(psycopg.Error, match="resume must increment attempt") as info:
            _set_run(conn, run_id, "queued")
    assert info.value.sqlstate == "TL004"


@pytest.mark.parametrize("column", ["window_id", "config_version_id"])
def test_run_keeps_its_window_and_config(meta: dict[str, str], column: str) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        if column == "config_version_id":
            other = new_id()
            _insert_config_version(conn, ids, other, version=2)
        else:
            other = new_id()
        run_id = _insert_run(conn, ids)
        with pytest.raises(psycopg.Error) as info:
            conn.execute(
                f"UPDATE meta.runs SET {column} = %s WHERE id = %s",  # noqa: S608  # parametrized literal
                (other, run_id),
            )
    assert info.value.sqlstate == "TL004"


#  one open run per pipeline


def test_second_open_run_for_a_pipeline_is_rejected(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        _insert_run(conn, ids)
        with pytest.raises(errors.UniqueViolation, match="uq_runs_one_open_per_pipeline"):
            _insert_run(conn, ids)


@pytest.mark.parametrize("holding", [("running",), ("running", "failed"), ("running", "blocked")])
def test_failed_and_blocked_runs_hold_the_slot(
    meta: dict[str, str], holding: tuple[str, ...]
) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids)
        for state in holding:
            _set_run(conn, run_id, state)
        with pytest.raises(errors.UniqueViolation):
            _insert_run(conn, ids)


def test_skipped_runs_and_finished_runs_free_the_slot(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        open_run = _insert_run(conn, ids)
        _insert_run(conn, ids, state="skipped")  # recorded alongside the open run
        _set_run(conn, open_run, "running")
        _set_run(conn, open_run, "succeeded")
        _insert_run(conn, ids)  # the slot is free again


#  roles (section 10)


@pytest.mark.parametrize(
    "table", ["connections", "source_profiles", "runs", "workspaces", "data_keys"]
)
def test_ai_role_cannot_read_credentials_or_real_values(meta: dict[str, str], table: str) -> None:
    with _connect(meta["threadline_ai"]) as conn, pytest.raises(errors.InsufficientPrivilege):
        conn.execute(f"SELECT * FROM meta.{table}")  # noqa: S608  # parametrized literal


def test_ai_role_reads_minimised_metadata_through_its_view(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
    with _connect(meta["threadline_ai"]) as conn:
        row = conn.execute(
            "SELECT field_metadata, value_hashes FROM meta.ai_draft_inputs WHERE draft_id = %s",
            (ids["draft"],),
        ).fetchone()
    assert row is not None
    field_metadata, value_hashes = row
    fields = {item["path"]: FieldMetadata.model_validate(item) for item in field_metadata}

    assert fields["created_at"].sensitive is False
    assert fields["created_at"].length_range == (20, 20)
    assert fields["created_at"].null_rate == pytest.approx(40 / 2000)
    assert fields["customer.phone"].sensitive is True  # PII detected by profiling
    assert fields["note"].sensitive is True  # marked sensitive by the user
    assert fields["note"].format_pattern is None
    serialised = json.dumps(field_metadata)
    for real_value in ("+254700000001", "+254799999999", "2021-01-01T00:00:00Z"):
        assert real_value not in serialised
    assert value_hashes == []


def test_api_role_can_write_drafts_but_not_delete_runs(meta: dict[str, str]) -> None:
    with _connect(meta[MIGRATOR]) as conn:
        ids = _seed(conn)
        run_id = _insert_run(conn, ids)
    with _connect(meta["threadline_api"]) as conn:
        conn.execute(
            "UPDATE meta.mapping_drafts SET revision = revision + 1 WHERE id = %s", (ids["draft"],)
        )
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("DELETE FROM meta.runs WHERE id = %s", (run_id,))
