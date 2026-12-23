# One image for every Python service: api, worker-runs, worker-ai, beat, migrate
# (TAD section 11). The command differs per service in compose.yaml.

# ---- build: resolve the locked dependencies into a virtualenv ----
FROM ghcr.io/astral-sh/uv:0.9.7-python3.12-bookworm-slim AS build
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

# ---- runtime: no build tools, no uv, non-root ----
FROM python:3.12-slim-bookworm AS runtime
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 threadline \
 && useradd --system --uid 10001 --gid threadline --home-dir /app --shell /usr/sbin/nologin threadline \
 && mkdir -p /data/uploads /data/runs /data/tmp \
 && chown -R threadline:threadline /data
WORKDIR /app
COPY --from=build --chown=threadline:threadline /app/.venv /app/.venv
COPY --chown=threadline:threadline alembic.ini ./
USER threadline
EXPOSE 8000
CMD ["uvicorn", "--factory", "threadline.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
