"""
winxploit.api.routes.workspaces - Workspace Management Routes
===============================================================

Provides REST endpoints for managing workspaces (engagement scoping).

Endpoints
---------
* ``GET    /api/v1/workspaces``               -- List all workspaces.
* ``POST   /api/v1/workspaces``               -- Create a workspace.
* ``PUT    /api/v1/workspaces/{name}/activate``-- Switch active workspace.
* ``DELETE /api/v1/workspaces/{name}``         -- Delete a workspace.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from winxploit.api.auth import APIKey, require_api_key, require_scope
from winxploit.api.schemas import (
    StatusResponse,
    WorkspaceCreateRequest,
    WorkspaceInfo,
)

logger = logging.getLogger("winxploit.api.routes.workspaces")

router = APIRouter(prefix="/api/v1/workspaces", tags=["workspaces"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_db_session_factory: Any = None
_event_bus: Any = None
_active_workspace: str = "default"


def set_workspace_services(
    db_session_factory: Any = None,
    event_bus: Any = None,
) -> None:
    """Inject services into this router module."""
    global _db_session_factory, _event_bus
    _db_session_factory = db_session_factory
    _event_bus = event_bus


def _get_db():
    if _db_session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialised.",
        )
    return _db_session_factory


def get_active_workspace() -> str:
    """Return the name of the currently active workspace."""
    return _active_workspace


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _workspace_to_dict(ws: Any) -> dict[str, Any]:
    """Convert an ORM Workspace to a response dict."""
    created = getattr(ws, "created_at", None)
    return {
        "id": ws.id,
        "name": ws.name,
        "description": getattr(ws, "description", None),
        "created_at": created.isoformat() if isinstance(created, datetime) else None,
        "target_range": getattr(ws, "target_range", None),
        "db_path": getattr(ws, "db_path", None),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[WorkspaceInfo],
    summary="List workspaces",
    dependencies=[Depends(require_scope("read"))],
)
async def list_workspaces(
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return all workspaces."""
    from winxploit.database.models import Workspace

    db_factory = _get_db()
    async with db_factory() as session:
        from sqlalchemy import select
        result = await session.execute(select(Workspace))
        workspaces = result.scalars().all()
        return [_workspace_to_dict(ws) for ws in workspaces]


@router.post(
    "",
    response_model=WorkspaceInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Create workspace",
    dependencies=[Depends(require_scope("admin"))],
)
async def create_workspace(
    body: WorkspaceCreateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Create a new workspace."""
    from sqlalchemy import select

    from winxploit.database.models import Workspace

    db_factory = _get_db()
    async with db_factory() as session:
        # Check uniqueness.
        stmt = select(Workspace).where(Workspace.name == body.name)
        result = await session.execute(stmt)
        existing = result.scalars().first()
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Workspace '{body.name}' already exists.",
            )

        ws = Workspace(
            name=body.name,
            description=body.description,
            target_range=body.target_range,
        )
        session.add(ws)
        await session.flush()
        await session.refresh(ws)
        await session.commit()

        return _workspace_to_dict(ws)


@router.put(
    "/{name}/activate",
    response_model=StatusResponse,
    summary="Activate workspace",
    dependencies=[Depends(require_scope("admin"))],
)
async def activate_workspace(
    name: str,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Switch the active workspace.

    This affects which database/scope is used for subsequent operations.
    """
    global _active_workspace
    from sqlalchemy import select

    from winxploit.database.models import Workspace

    db_factory = _get_db()
    async with db_factory() as session:
        stmt = select(Workspace).where(Workspace.name == name)
        result = await session.execute(stmt)
        ws = result.scalars().first()
        if ws is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Workspace not found: {name}",
            )

    old = _active_workspace
    _active_workspace = name

    # Publish event.
    if _event_bus is not None:
        with contextlib.suppress(Exception):
            await _event_bus.publish(
                "workspace.switched",
                data={"old": old, "new": name},
                source="api",
            )

    return {
        "ok": True,
        "message": f"Switched workspace from '{old}' to '{name}'.",
        "workspace": _workspace_to_dict(ws),
    }


@router.delete(
    "/{name}",
    response_model=StatusResponse,
    summary="Delete workspace",
    dependencies=[Depends(require_scope("admin"))],
)
async def delete_workspace(
    name: str,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Delete a workspace.

    The ``default`` workspace cannot be deleted.
    """
    if name == "default":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the 'default' workspace.",
        )

    if name == _active_workspace:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the currently active workspace. Switch first.",
        )

    from sqlalchemy import select

    from winxploit.database.models import Workspace

    db_factory = _get_db()
    async with db_factory() as session:
        stmt = select(Workspace).where(Workspace.name == name)
        result = await session.execute(stmt)
        ws = result.scalars().first()
        if ws is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Workspace not found: {name}",
            )

        await session.delete(ws)
        await session.commit()
        return {"ok": True, "message": f"Workspace '{name}' deleted."}
