#!/usr/bin/env bash
# Runs once, on an empty postgres volume (docker-entrypoint-initdb.d).
# Creates the metadata and demo destination databases and the metadata login roles
# (TAD section 7, Database Design section 10). Passwords come from the DSN secret files;
# psql variables quote them, so no password is ever part of the SQL text or a log line.
# Grants on tables belong to Alembic revision 0001 (P1-02), not to this script.
set -euo pipefail

password_from_dsn() {
    # postgresql://role:PASSWORD@host:port/db -> PASSWORD
    sed -E 's#^[a-z]+://[^:]+:([^@]+)@.*$#\1#' "$1"
}

create_role() {
    local role="$1" secret="$2"
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
        -v role="$role" -v pw="$(password_from_dsn "/run/secrets/$secret")" <<'SQL'
CREATE ROLE :"role" LOGIN PASSWORD :'pw';
SQL
}

create_role threadline_migrator meta_dsn_migrator
create_role threadline_api      meta_dsn_api
create_role threadline_runner   meta_dsn_runner
create_role threadline_ai       meta_dsn_ai
create_role threadline_jobs     meta_dsn_jobs

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
CREATE DATABASE threadline_meta OWNER threadline_migrator;
CREATE DATABASE threadline_dest;
REVOKE CONNECT ON DATABASE threadline_meta FROM PUBLIC;
GRANT CONNECT ON DATABASE threadline_meta
    TO threadline_api, threadline_runner, threadline_ai, threadline_jobs;
SQL
