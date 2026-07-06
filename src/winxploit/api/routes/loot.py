"""
winxploit.api.routes.loot - Loot Management Routes
=====================================================

Provides REST endpoints for CRUD operations on loot items (files,
configurations, secrets) captured from target systems.

Endpoints
---------
* ``GET    /api/v1/loot``       -- List loot with filters.
* ``GET    /api/v1/loot/{id}``  -- Get loot details.
* ``POST   /api/v1/loot``       -- Add a loot item.
* ``PUT    /api/v1/loot/{id}``  -- Update a loot item.
* ``DELETE /api/v1/loot/{id}``  -- Delete a loot item.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from winxploit.api.auth import APIKey, require_api_key, require_scope
from winxploit.api.schemas import (
    LootCreateRequest,
    LootInfo,
    LootUpdateRequest,
    StatusResponse,
)

logger = logging.getLogger("winxploit.api.routes.loot")

router = APIRouter(prefix="/api/v1/loot", tags=["loot"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_db_session_factory: Any = None


def set_loot_services(db_session_factory: Any = None) -> None:
    """Inject services into this router module."""
    global _db_session_factory
    _db_session_factory = db_session_factory


def _get_db():
    if _db_session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialised.",
        )
    return _db_session_factory


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _loot_to_dict(loot: Any) -> dict[str, Any]:
    """Convert an ORM Loot to a response dict."""
    collected = getattr(loot, "collected_at", None)
    return {
        "id": loot.id,
        "host_id": getattr(loot, "host_id", None),
        "session_id": getattr(loot, "session_id", None),
        "module_name": getattr(loot, "module_name", None),
        "loot_type": loot.loot_type,
        "path": getattr(loot, "path", None),
        "description": getattr(loot, "description", None),
        "data": getattr(loot, "data", None),
        "collected_at": collected.isoformat() if isinstance(collected, datetime) else None,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[LootInfo],
    summary="List loot",
    dependencies=[Depends(require_scope("read"))],
)
async def list_loot(
    loot_type: str | None = Query(None, description="Filter by loot type."),
    host_id: int | None = Query(None, description="Filter by host ID."),
    session_id: int | None = Query(None, description="Filter by session ID."),
    module_name: str | None = Query(None, description="Filter by module name."),
    search: str | None = Query(None, description="Free-text search across description/path."),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return a paginated, filtered list of loot items."""
    from winxploit.database.repository import LootRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = LootRepository(session)

        if loot_type:
            items = await repo.find_by_type(loot_type)
        elif host_id is not None:
            items = await repo.find_by_host(host_id)
        elif session_id is not None:
            items = await repo.find_by_session(session_id)
        elif module_name:
            items = await repo.find_by_module(module_name)
        elif search:
            items = await repo.search(search)
        else:
            items = await repo.get_all(offset=offset, limit=limit)

        result = [_loot_to_dict(item) for item in items]

        # Apply pagination for filtered results.
        if loot_type or host_id is not None or session_id is not None or module_name or search:
            return result[offset: offset + limit]
        return result


@router.get(
    "/{loot_id}",
    response_model=LootInfo,
    summary="Get loot details",
    dependencies=[Depends(require_scope("read"))],
)
async def get_loot(
    loot_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Return detailed information about a specific loot item."""
    from winxploit.database.repository import LootRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = LootRepository(session)
        loot = await repo.get_by_id(loot_id)
        if loot is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Loot not found: {loot_id}",
            )
        return _loot_to_dict(loot)


@router.post(
    "",
    response_model=LootInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Add loot",
    dependencies=[Depends(require_scope("write"))],
)
async def create_loot(
    body: LootCreateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Add a new loot item to the database."""
    from winxploit.database.repository import LootRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = LootRepository(session)
        kwargs = body.model_dump(exclude_none=True)
        loot = await repo.create(**kwargs)
        await session.commit()
        return _loot_to_dict(loot)


@router.put(
    "/{loot_id}",
    response_model=LootInfo,
    summary="Update loot",
    dependencies=[Depends(require_scope("write"))],
)
async def update_loot(
    loot_id: int,
    body: LootUpdateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Update fields on an existing loot item."""
    from winxploit.database.repository import LootRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = LootRepository(session)
        updates = body.model_dump(exclude_none=True)
        if not updates:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No fields to update.",
            )

        loot = await repo.update_by_id(loot_id, **updates)
        if loot is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Loot not found: {loot_id}",
            )
        await session.commit()
        return _loot_to_dict(loot)


@router.delete(
    "/{loot_id}",
    response_model=StatusResponse,
    summary="Delete loot",
    dependencies=[Depends(require_scope("write"))],
)
async def delete_loot(
    loot_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Delete a loot item by ID."""
    from winxploit.database.repository import LootRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = LootRepository(session)
        deleted = await repo.delete_by_id(loot_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Loot not found: {loot_id}",
            )
        await session.commit()
        return {"ok": True, "message": f"Loot {loot_id} deleted."}
