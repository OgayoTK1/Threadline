"""The caller's workspace (Contracts section 12, "Auth and workspace").

There is no workspace ID in these paths: the workspace is always the caller's own, from
the authenticated principal, so no request can name another workspace.
"""

from __future__ import annotations

from fastapi import APIRouter

from threadline.api.deps import Admin, Context, Viewer
from threadline.api.errors import ApiError
from threadline.api.schemas import WorkspacePatch, WorkspaceView
from threadline.contracts import ErrorCode
from threadline.db import auth as repo

router = APIRouter(prefix="/workspace", tags=["workspace"])


def workspace_view(row: repo.WorkspaceRow) -> WorkspaceView:
    return WorkspaceView(
        workspace_id=row.id,
        name=row.name,
        llm_mode=row.llm_mode,  # type: ignore[arg-type]  # the CHECK constraint limits values
        quarantine_max_retention_days=row.quarantine_max_retention_days,
        created_at=row.created_at,
    )


@router.get("")
async def get_workspace(ctx: Context, principal: Viewer) -> WorkspaceView:
    async with ctx.engine.connect() as conn:
        row = await repo.get_workspace(conn, principal.workspace_id)
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "No such workspace.")
    return workspace_view(row)


@router.patch("")
async def update_workspace(body: WorkspacePatch, ctx: Context, principal: Admin) -> WorkspaceView:
    async with ctx.engine.begin() as conn:
        row = await repo.update_workspace(conn, principal.workspace_id, body.changes())
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "No such workspace.")
    return workspace_view(row)
