"""Metadata baseline: every table, constraint, index, trigger, view and grant.

Database Design v1.0 sections 3-6, section 8 rules 1, 2 and 4, section 9 and section 10,
including the changes listed as DB-10 to DB-15. Rule 5 (forward-only checkpoints) lives in
each destination's ``_threadline`` schema and is created by the destination bootstrap
(P1-12); ``meta.run_stage_daily`` (section 11) arrives with the roll-up job (P3-09).

Precondition: the login roles exist (``deploy/postgres/initdb/10-roles.sh`` creates them).
A missing role fails the GRANT statements, and so the whole migration.

Revision ID: 0001
Revises:
Create Date: 2026-12-24
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = """
CREATE SCHEMA meta;
"""

# section 3: identity and security

IDENTITY = """
CREATE TABLE meta.workspaces (
    id              uuid PRIMARY KEY,
    name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    llm_mode        text NOT NULL DEFAULT 'hosted'
                    CONSTRAINT ck_workspaces_llm_mode CHECK (llm_mode IN ('hosted', 'local')),
    quarantine_max_retention_days int NOT NULL DEFAULT 180
                    CHECK (quarantine_max_retention_days BETWEEN 1 AND 365),
    pii_hash_salt   bytea NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE meta.users (
    id              uuid PRIMARY KEY,
    email           text NOT NULL,
    password_hash   text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_login_at   timestamptz,
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT ck_users_email_lower CHECK (email = lower(email))
);

CREATE TABLE meta.workspace_members (
    workspace_id    uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    user_id         uuid NOT NULL REFERENCES meta.users (id) ON DELETE CASCADE,
    role            text NOT NULL DEFAULT 'admin'
                    CONSTRAINT ck_workspace_members_role
                    CHECK (role IN ('admin', 'operator', 'viewer')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE meta.refresh_tokens (
    id              uuid PRIMARY KEY,
    user_id         uuid NOT NULL REFERENCES meta.users (id) ON DELETE CASCADE,
    family_id       uuid NOT NULL,
    token_hash      bytea NOT NULL,
    issued_at       timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    replaced_by     uuid REFERENCES meta.refresh_tokens (id),
    CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT ck_refresh_tokens_expiry CHECK (expires_at > issued_at)
);

CREATE TABLE meta.data_keys (
    id              uuid PRIMARY KEY,
    workspace_id    uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    wrapped_dek     bytea NOT NULL,
    kek_version     int NOT NULL CHECK (kek_version >= 1),
    status          text NOT NULL DEFAULT 'active'
                    CONSTRAINT ck_data_keys_status
                    CHECK (status IN ('active', 'decrypt_only', 'retired')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    retired_at      timestamptz,
    CONSTRAINT uq_data_keys_workspace_id_id UNIQUE (workspace_id, id)
);

CREATE UNIQUE INDEX uq_data_keys_one_active
    ON meta.data_keys (workspace_id) WHERE status = 'active';
"""

# section 4: sources

SOURCES = """
CREATE TABLE meta.connections (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    role                text NOT NULL CONSTRAINT ck_connections_role
                        CHECK (role IN ('source', 'destination')),
    kind                text NOT NULL CONSTRAINT ck_connections_kind
                        CHECK (kind IN ('csv', 'excel', 'postgres', 'shopify')),
    name                text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    source_instance_id  text CHECK (source_instance_id ~ '^[a-z][a-z0-9_]{1,62}$'),
    settings            jsonb NOT NULL,
    ciphertext          bytea,
    data_key_id         uuid,
    key_version         int,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT uq_connections_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_connections_source_instance UNIQUE (workspace_id, source_instance_id),
    CONSTRAINT fk_connections_data_key FOREIGN KEY (workspace_id, data_key_id)
        REFERENCES meta.data_keys (workspace_id, id),
    CONSTRAINT ck_connections_source_id CHECK (
        (role = 'source' AND source_instance_id IS NOT NULL) OR
        (role = 'destination' AND source_instance_id IS NULL)),
    CONSTRAINT ck_connections_destination_kind CHECK (role = 'source' OR kind = 'postgres'),
    CONSTRAINT ck_connections_secret CHECK (
        (kind IN ('csv', 'excel') AND ciphertext IS NULL) OR
        (kind NOT IN ('csv', 'excel') AND ciphertext IS NOT NULL
            AND data_key_id IS NOT NULL AND key_version IS NOT NULL))
);

CREATE TABLE meta.uploads (
    id              uuid NOT NULL,
    workspace_id    uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    filename        text NOT NULL,
    storage_uri     text NOT NULL,
    size_bytes      bigint NOT NULL CHECK (size_bytes > 0),
    sha256          text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT uq_uploads_workspace_id_id UNIQUE (workspace_id, id)
);

CREATE TABLE meta.source_profiles (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL,
    connection_id       uuid NOT NULL,
    schema_hash         text NOT NULL,
    contract_version    int NOT NULL DEFAULT 1,
    source_schema       jsonb NOT NULL,
    profile             jsonb NOT NULL,
    value_hashes        jsonb NOT NULL DEFAULT '[]',
    sampled_rows        int NOT NULL CHECK (sampled_rows >= 0),
    profiled_at         timestamptz NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_source_profiles_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT fk_source_profiles_connection FOREIGN KEY (workspace_id, connection_id)
        REFERENCES meta.connections (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE meta.sensitive_fields (
    workspace_id    uuid NOT NULL,
    connection_id   uuid NOT NULL,
    stream_id       text NOT NULL,
    path            text NOT NULL,
    marked_by       uuid NOT NULL REFERENCES meta.users (id),
    marked_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, connection_id, stream_id, path),
    CONSTRAINT fk_sensitive_fields_connection FOREIGN KEY (workspace_id, connection_id)
        REFERENCES meta.connections (workspace_id, id) ON DELETE CASCADE
);
"""

# section 5: design

DESIGN = """
CREATE TABLE meta.pipelines (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    name                text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    source_connection_id      uuid NOT NULL,
    destination_connection_id uuid NOT NULL,
    schedule_cron       text,
    schedule_timezone   text NOT NULL DEFAULT 'UTC',
    last_scheduled_for  timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT uq_pipelines_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT fk_pipelines_source FOREIGN KEY (workspace_id, source_connection_id)
        REFERENCES meta.connections (workspace_id, id),
    CONSTRAINT fk_pipelines_destination FOREIGN KEY (workspace_id, destination_connection_id)
        REFERENCES meta.connections (workspace_id, id)
);

CREATE TABLE meta.mapping_drafts (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL,
    pipeline_id         uuid NOT NULL,
    based_on_profile_id uuid NOT NULL,
    destination_mode    text NOT NULL CHECK (destination_mode IN ('existing', 'proposed')),
    config              jsonb NOT NULL,
    proposals           jsonb NOT NULL DEFAULT '[]',
    status              text NOT NULL DEFAULT 'editing'
                        CONSTRAINT ck_mapping_drafts_status
                        CHECK (status IN ('editing', 'validated', 'approved', 'discarded')),
    revision            int NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_by          uuid NOT NULL REFERENCES meta.users (id),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT uq_mapping_drafts_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT fk_mapping_drafts_pipeline FOREIGN KEY (workspace_id, pipeline_id)
        REFERENCES meta.pipelines (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_mapping_drafts_profile FOREIGN KEY (workspace_id, based_on_profile_id)
        REFERENCES meta.source_profiles (workspace_id, id)
);

CREATE TABLE meta.config_versions (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL,
    pipeline_id         uuid NOT NULL,
    version             int NOT NULL CHECK (version >= 1),
    schema_version      int NOT NULL CHECK (schema_version >= 1),
    doc                 jsonb NOT NULL,
    doc_sha256          text NOT NULL,
    state               text NOT NULL
                        CONSTRAINT ck_config_versions_state CHECK (state IN
                        ('approved', 'active', 'superseded', 'needs_reapproval')),
    source_profile_id   uuid NOT NULL,
    draft_id            uuid NOT NULL,
    approved_by         uuid NOT NULL REFERENCES meta.users (id),
    approved_at         timestamptz NOT NULL DEFAULT now(),
    quarantine_payload_mode text NOT NULL DEFAULT 'redacted'
                        CHECK (quarantine_payload_mode IN ('redacted', 'key_only', 'full')),
    PRIMARY KEY (id),
    CONSTRAINT uq_config_versions_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_config_versions_pipeline_version UNIQUE (pipeline_id, version),
    CONSTRAINT fk_config_versions_pipeline FOREIGN KEY (workspace_id, pipeline_id)
        REFERENCES meta.pipelines (workspace_id, id),
    CONSTRAINT fk_config_versions_profile FOREIGN KEY (workspace_id, source_profile_id)
        REFERENCES meta.source_profiles (workspace_id, id),
    CONSTRAINT fk_config_versions_draft FOREIGN KEY (workspace_id, draft_id)
        REFERENCES meta.mapping_drafts (workspace_id, id)
);

CREATE UNIQUE INDEX uq_config_versions_one_active
    ON meta.config_versions (pipeline_id) WHERE state = 'active';

CREATE TABLE meta.ai_traces (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    draft_id            uuid,
    run_id              uuid,
    task                text NOT NULL CHECK (task IN ('mapping', 'transform', 'explain')),
    provider            text NOT NULL CHECK (provider IN ('hosted', 'local')),
    model               text NOT NULL,
    prompt_version      text NOT NULL,
    input_sha256        text NOT NULL,
    output_sha256       text,
    output_valid        boolean NOT NULL,
    retries             smallint NOT NULL DEFAULT 0 CHECK (retries BETWEEN 0 AND 1),
    fell_back           boolean NOT NULL DEFAULT false,
    latency_ms          int NOT NULL CHECK (latency_ms >= 0),
    input_tokens        int,
    output_tokens       int,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT ck_ai_traces_subject CHECK (
        (task = 'explain' AND run_id IS NOT NULL AND draft_id IS NULL) OR
        (task <> 'explain' AND draft_id IS NOT NULL AND run_id IS NULL))
);
"""

# section 6: execution

EXECUTION = """
CREATE TABLE meta.runs (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL,
    pipeline_id         uuid NOT NULL,
    config_version_id   uuid NOT NULL,
    trigger             text NOT NULL CHECK (trigger IN ('manual', 'schedule')),
    state               text NOT NULL DEFAULT 'queued'
                        CONSTRAINT ck_runs_state CHECK (state IN ('queued', 'running', 'succeeded',
                        'failed', 'blocked', 'abandoned', 'cancelled', 'skipped')),
    state_reason        text,
    attempt             int NOT NULL DEFAULT 1 CHECK (attempt >= 1),
    window_id           uuid,
    window_kind         text CHECK (window_kind IN
                        ('file_snapshot', 'watermark', 'full_scan', 'api_cursor')),
    window_end          timestamptz,
    window_doc          jsonb,
    scheduled_for       timestamptz,
    worker_id           text,
    heartbeat_at        timestamptz,
    cancel_requested_at timestamptz,
    requeued_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    started_at          timestamptz,
    finished_at         timestamptz,
    PRIMARY KEY (id),
    CONSTRAINT uq_runs_workspace_id_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_runs_schedule_slot UNIQUE (pipeline_id, scheduled_for),
    CONSTRAINT fk_runs_pipeline FOREIGN KEY (workspace_id, pipeline_id)
        REFERENCES meta.pipelines (workspace_id, id),
    CONSTRAINT fk_runs_config_version FOREIGN KEY (workspace_id, config_version_id)
        REFERENCES meta.config_versions (workspace_id, id),
    CONSTRAINT ck_runs_window CHECK (
        state = 'skipped' OR
        (window_id IS NOT NULL AND window_kind IS NOT NULL AND window_end IS NOT NULL
            AND window_doc IS NOT NULL)),
    CONSTRAINT ck_runs_reason CHECK (
        state NOT IN ('failed', 'blocked', 'skipped') OR state_reason IS NOT NULL)
);

CREATE UNIQUE INDEX uq_runs_one_open_per_pipeline
    ON meta.runs (pipeline_id) WHERE state IN ('queued', 'running', 'failed', 'blocked');

CREATE TABLE meta.run_attempts (
    workspace_id        uuid NOT NULL,
    run_id              uuid NOT NULL,
    attempt             int NOT NULL CHECK (attempt >= 1),
    started_at          timestamptz NOT NULL DEFAULT now(),
    finished_at         timestamptz,
    outcome             text CHECK (outcome IN ('succeeded', 'failed', 'blocked', 'cancelled')),
    outcome_reason      text,
    PRIMARY KEY (run_id, attempt),
    CONSTRAINT fk_run_attempts_run FOREIGN KEY (workspace_id, run_id)
        REFERENCES meta.runs (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE meta.run_batches (
    workspace_id        uuid NOT NULL,
    run_id              uuid NOT NULL,
    stream_id           text NOT NULL,
    batch_no            int NOT NULL CHECK (batch_no >= 1),
    attempt             int NOT NULL CHECK (attempt >= 1),
    window_id           uuid NOT NULL,
    position            jsonb NOT NULL,
    parent_batch_no     int,
    rows_read           int NOT NULL CHECK (rows_read >= 0),
    rows_written        int NOT NULL CHECK (rows_written >= 0),
    rows_quarantined    int NOT NULL CHECK (rows_quarantined >= 0),
    committed_at        timestamptz NOT NULL,
    PRIMARY KEY (run_id, stream_id, batch_no),
    CONSTRAINT fk_run_batches_run FOREIGN KEY (workspace_id, run_id)
        REFERENCES meta.runs (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE meta.run_stage_metrics (
    workspace_id        uuid NOT NULL,
    run_id              uuid NOT NULL,
    attempt             int NOT NULL,
    stream_id           text NOT NULL,
    batch_no            int NOT NULL,
    stage               text NOT NULL CHECK (stage IN
                        ('extract', 'transform', 'validate', 'quarantine', 'load', 'commit')),
    wall_ms             int NOT NULL CHECK (wall_ms >= 0),
    wait_ms             int NOT NULL DEFAULT 0 CHECK (wait_ms >= 0),
    rows_in             int NOT NULL CHECK (rows_in >= 0),
    rows_out            int NOT NULL CHECK (rows_out >= 0),
    rows_failed         int NOT NULL DEFAULT 0 CHECK (rows_failed >= 0),
    recorded_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, attempt, stream_id, batch_no, stage),
    CONSTRAINT fk_run_stage_metrics_run FOREIGN KEY (workspace_id, run_id)
        REFERENCES meta.runs (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE meta.async_tasks (
    id                  uuid NOT NULL,
    workspace_id        uuid NOT NULL REFERENCES meta.workspaces (id) ON DELETE CASCADE,
    type                text NOT NULL CHECK (type IN ('profile', 'recommend', 'preview',
                        'key_check', 'run', 'explain', 'export', 'purge')),
    status              text NOT NULL DEFAULT 'queued' CHECK (status IN
                        ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    resource_type       text NOT NULL CHECK (resource_type IN ('connection', 'draft', 'run')),
    resource_id         uuid NOT NULL,
    celery_task_id      text,
    progress            real CHECK (progress BETWEEN 0 AND 1),
    result_ref          text CHECK (result_ref LIKE '/%'),
    error               jsonb,
    created_at          timestamptz NOT NULL DEFAULT now(),
    started_at          timestamptz,
    finished_at         timestamptz,
    PRIMARY KEY (id),
    CONSTRAINT ck_async_tasks_error CHECK ((status = 'failed') = (error IS NOT NULL)),
    CONSTRAINT ck_async_tasks_result CHECK (result_ref IS NULL OR status = 'succeeded')
);

CREATE UNIQUE INDEX uq_async_tasks_one_unfinished
    ON meta.async_tasks (resource_type, resource_id, type)
    WHERE status IN ('queued', 'running');

CREATE TABLE meta.system_heartbeats (
    name                text PRIMARY KEY,
    beat_at             timestamptz NOT NULL
);
"""

#  section 8: rules 1, 2, 4

TRIGGERS = """
CREATE FUNCTION meta.protect_config_versions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'config versions cannot be deleted' USING ERRCODE = 'TL001';
    END IF;
    IF (NEW.doc, NEW.doc_sha256, NEW.version, NEW.schema_version, NEW.pipeline_id,
        NEW.approved_by, NEW.approved_at, NEW.quarantine_payload_mode)
       IS DISTINCT FROM
       (OLD.doc, OLD.doc_sha256, OLD.version, OLD.schema_version, OLD.pipeline_id,
        OLD.approved_by, OLD.approved_at, OLD.quarantine_payload_mode) THEN
        RAISE EXCEPTION 'only state may change on a config version' USING ERRCODE = 'TL001';
    END IF;
    IF NOT (OLD.state, NEW.state) IN (
        ('approved', 'active'), ('active', 'superseded'), ('active', 'needs_reapproval'),
        ('approved', 'superseded'), ('needs_reapproval', 'superseded'))
       AND OLD.state <> NEW.state THEN
        RAISE EXCEPTION 'invalid config state change % -> %', OLD.state, NEW.state
            USING ERRCODE = 'TL002';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_config_versions_protect
    BEFORE UPDATE OR DELETE ON meta.config_versions
    FOR EACH ROW EXECUTE FUNCTION meta.protect_config_versions();

CREATE FUNCTION meta.protect_source_instance_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id
       OR NEW.role IS DISTINCT FROM OLD.role THEN
        RAISE EXCEPTION 'source_instance_id and role are immutable' USING ERRCODE = 'TL003';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_connections_protect_identity
    BEFORE UPDATE ON meta.connections
    FOR EACH ROW EXECUTE FUNCTION meta.protect_source_instance_id();

-- Deviation from Database Design rule 4 (user decision, 24 Dec 2026): the spec returned
-- early when the state did not change, which skipped the window and config checks below.
-- Only the transition check is now conditional on a state change.
CREATE FUNCTION meta.check_run_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state <> NEW.state AND NOT (OLD.state, NEW.state) IN (
        ('queued', 'running'), ('queued', 'cancelled'),
        ('running', 'succeeded'), ('running', 'failed'), ('running', 'blocked'),
        ('running', 'cancelled'),
        ('failed', 'queued'), ('failed', 'abandoned'),
        ('blocked', 'queued'), ('blocked', 'abandoned')) THEN
        RAISE EXCEPTION 'invalid run state change % -> %', OLD.state, NEW.state
            USING ERRCODE = 'TL004';
    END IF;
    IF (OLD.window_id, OLD.window_doc) IS DISTINCT FROM (NEW.window_id, NEW.window_doc)
       AND OLD.window_kind <> 'full_scan' THEN
        RAISE EXCEPTION 'a run keeps its extraction window' USING ERRCODE = 'TL004';
    END IF;
    IF NEW.config_version_id <> OLD.config_version_id THEN
        RAISE EXCEPTION 'a run keeps its config version' USING ERRCODE = 'TL004';
    END IF;
    IF OLD.state = 'failed' AND NEW.state = 'queued' AND NEW.attempt <> OLD.attempt + 1 THEN
        RAISE EXCEPTION 'resume must increment attempt by 1' USING ERRCODE = 'TL004';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_runs_transition
    BEFORE UPDATE ON meta.runs
    FOR EACH ROW EXECUTE FUNCTION meta.check_run_transition();
"""

# ---------------------------------------------------------------- section 9: indexes

INDEXES = """
CREATE INDEX ix_connections_workspace_created
    ON meta.connections (workspace_id, created_at DESC);
CREATE INDEX ix_source_profiles_connection_profiled
    ON meta.source_profiles (workspace_id, connection_id, profiled_at DESC);
CREATE INDEX ix_runs_pipeline_created
    ON meta.runs (workspace_id, pipeline_id, created_at DESC);
CREATE INDEX ix_runs_running_heartbeat
    ON meta.runs (heartbeat_at) WHERE state = 'running';
CREATE INDEX ix_async_tasks_resource
    ON meta.async_tasks (workspace_id, resource_type, resource_id)
    WHERE status IN ('queued', 'running');
CREATE INDEX ix_refresh_tokens_expires ON meta.refresh_tokens (expires_at);
CREATE INDEX ix_refresh_tokens_family ON meta.refresh_tokens (family_id);
CREATE INDEX ix_ai_traces_draft ON meta.ai_traces (draft_id) WHERE draft_id IS NOT NULL;
CREATE INDEX ix_ai_traces_created ON meta.ai_traces (created_at);
"""

# section 10: AI view

# Mirrors profiling.to_metadata() (Contracts section 4) for the fields the profile holds:
# a sensitive field (PII detected, or marked by the user in the profile or in
# sensitive_fields) carries only its name and type; no real value, minimum or maximum is
# ever output. description and synthetic_samples are not in the profile, so they are
# null and empty here (see the P1-02 report).
AI_VIEW = """
CREATE FUNCTION meta.to_field_metadata(profile jsonb, sensitive_paths text[])
RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(jsonb_agg(
        CASE WHEN s.sensitive THEN jsonb_build_object(
            'stream_id', col->>'stream_id',
            'path', col->>'path',
            'field_type', col->>'field_type',
            'description', NULL::text,
            'sensitive', true,
            'null_rate', NULL::numeric,
            'distinct_ratio', NULL::numeric,
            'length_range', NULL::jsonb,
            'format_pattern', NULL::text,
            'synthetic_samples', '[]'::jsonb)
        ELSE jsonb_build_object(
            'stream_id', col->>'stream_id',
            'path', col->>'path',
            'field_type', col->>'field_type',
            'description', NULL::text,
            'sensitive', false,
            'null_rate', (col->>'null_count')::numeric
                / nullif((col->>'row_count')::numeric, 0),
            'distinct_ratio', least(1, (col->>'distinct_count')::numeric
                / nullif((col->>'row_count')::numeric, 0)),
            'length_range', CASE
                WHEN jsonb_typeof(col->'min_length') = 'number'
                 AND jsonb_typeof(col->'max_length') = 'number'
                THEN jsonb_build_array(col->'min_length', col->'max_length') END,
            'format_pattern', col->>'format_pattern',
            'synthetic_samples', '[]'::jsonb)
        END ORDER BY ord), '[]'::jsonb)
    FROM jsonb_array_elements(profile->'columns') WITH ORDINALITY AS c(col, ord)
    CROSS JOIN LATERAL (
        SELECT (jsonb_typeof(col->'pii_kind') = 'string')
            OR coalesce((col->>'user_marked_sensitive')::boolean, false)
            OR (col->>'stream_id') || ':' || (col->>'path')
               = ANY (coalesce(sensitive_paths, '{}'::text[])) AS sensitive
    ) AS s
$$;

-- The AI worker reads profiles only through a view that strips real values.
CREATE VIEW meta.ai_draft_inputs AS
SELECT d.id AS draft_id, d.workspace_id,
       meta.to_field_metadata(p.profile, s.paths) AS field_metadata,
       p.value_hashes
FROM meta.mapping_drafts d
JOIN meta.source_profiles p ON p.workspace_id = d.workspace_id AND p.id = d.based_on_profile_id
LEFT JOIN LATERAL (
    SELECT array_agg(stream_id || ':' || path) AS paths
    FROM meta.sensitive_fields sf
    WHERE sf.workspace_id = p.workspace_id AND sf.connection_id = p.connection_id
) s ON true;
"""

#  section 10: privileges

# Where a role may UPDATE or DELETE ... WHERE, PostgreSQL also requires SELECT on the
# columns the WHERE clause reads. Section 10 omits those SELECT grants for threadline_ai
# (async_tasks, ai_traces) and threadline_jobs (its four purge tables); they are added
# here so the specified writes can run at all (see the P1-02 report).
GRANTS = """
GRANT USAGE ON SCHEMA meta
    TO threadline_api, threadline_runner, threadline_ai, threadline_jobs;

GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA meta TO threadline_api;
GRANT DELETE ON meta.mapping_drafts, meta.refresh_tokens, meta.sensitive_fields, meta.uploads
    TO threadline_api;

GRANT SELECT ON ALL TABLES IN SCHEMA meta TO threadline_runner;
GRANT INSERT, UPDATE ON meta.runs, meta.run_attempts, meta.run_batches,
    meta.run_stage_metrics, meta.async_tasks, meta.source_profiles TO threadline_runner;

REVOKE ALL ON ALL TABLES IN SCHEMA meta FROM threadline_ai;
GRANT SELECT ON meta.ai_draft_inputs, meta.mapping_drafts TO threadline_ai;
GRANT UPDATE (proposals, updated_at) ON meta.mapping_drafts TO threadline_ai;
GRANT INSERT, UPDATE ON meta.ai_traces, meta.async_tasks TO threadline_ai;
GRANT SELECT ON meta.ai_traces, meta.async_tasks TO threadline_ai;

GRANT DELETE ON meta.ai_traces, meta.run_stage_metrics, meta.async_tasks, meta.refresh_tokens
    TO threadline_jobs;
GRANT SELECT ON meta.ai_traces, meta.run_stage_metrics, meta.async_tasks, meta.refresh_tokens
    TO threadline_jobs;
"""


def _execute(sql: str) -> None:
    """Run literal SQL on the migration's own connection and transaction.

    The DBAPI cursor is called with no parameters, so psycopg reads ':' and '%' (as in
    ``LIKE '/%'``) literally instead of as placeholders.
    """
    cursor = op.get_bind().connection.cursor()
    try:
        cursor.execute(sql)
    finally:
        cursor.close()


def upgrade() -> None:
    for block in (SCHEMA, IDENTITY, SOURCES, DESIGN, EXECUTION, TRIGGERS, INDEXES, AI_VIEW, GRANTS):
        _execute(block)


def downgrade() -> None:
    # Every object of this revision lives in the meta schema; grants go with the objects.
    _execute("DROP SCHEMA meta CASCADE;")
