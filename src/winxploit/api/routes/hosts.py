"""
winxploit.api.routes.hosts - Host Management Routes
=====================================================

Provides REST endpoints for CRUD operations on target hosts and their
associated services.

Endpoints
---------
* ``GET    /api/v1/hosts``       -- List hosts with filters.
* ``GET    /api/v1/hosts/{id}``  -- Get host details with services.
* ``POST   /api/v1/hosts``       -- Add a new host.
* ``PUT    /api/v1/hosts/{id}``  -- Update a host.
* ``DELETE /api/v1/hosts/{id}``  -- Delete a host.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from winxploit.api.auth import APIKey, require_api_key, require_scope
from winxploit.api.schemas import (
    HostCreateRequest,
    HostInfo,
    HostUpdateRequest,
    StatusResponse,
)

logger = logging.getLogger("winxploit.api.routes.hosts")

router = APIRouter(prefix="/api/v1/hosts", tags=["hosts"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_db_session_factory: Any = None
_event_bus: Any = None


def set_host_services(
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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _host_to_dict(host: Any) -> dict[str, Any]:
    """Convert an ORM Host to a response dict."""
    services = []
    for svc in getattr(host, "services", []):
        disc = getattr(svc, "discovered_at", None)
        services.append({
            "id": svc.id,
            "port": svc.port,
            "protocol": getattr(svc, "protocol", "tcp"),
            "name": getattr(svc, "name", None),
            "version": getattr(svc, "version", None),
            "banner": getattr(svc, "banner", None),
            "state": getattr(svc, "state", "open"),
            "info": getattr(svc, "info", None),
            "discovered_at": disc.isoformat() if isinstance(disc, datetime) else None,
        })

    first_seen = getattr(host, "first_seen", None)
    last_seen = getattr(host, "last_seen", None)

    return {
        "id": host.id,
        "ip": host.ip,
        "hostname": getattr(host, "hostname", None),
        "os": getattr(host, "os", None),
        "os_version": getattr(host, "os_version", None),
        "os_build": getattr(host, "os_build", None),
        "architecture": getattr(host, "architecture", None),
        "domain": getattr(host, "domain", None),
        "is_domain_controller": getattr(host, "is_domain_controller", False),
        "first_seen": first_seen.isoformat() if isinstance(first_seen, datetime) else None,
        "last_seen": last_seen.isoformat() if isinstance(last_seen, datetime) else None,
        "notes": getattr(host, "notes", None),
        "tags": getattr(host, "tags", None),
        "services": services,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[HostInfo],
    summary="List hosts",
    dependencies=[Depends(require_scope("read"))],
)
async def list_hosts(
    search: str | None = Query(None, description="Free-text search across IP, hostname, OS, domain."),
    domain: str | None = Query(None, description="Filter by domain name."),
    os_filter: str | None = Query(None, alias="os", description="Filter by OS name."),
    dc_only: bool = Query(False, description="Only return domain controllers."),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return a paginated list of hosts."""
    from winxploit.database.repository import HostRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = HostRepository(session)

        if search:
            hosts = await repo.search(search)
        elif domain:
            hosts = await repo.find_by_domain(domain)
        elif dc_only:
            hosts = await repo.find_domain_controllers()
        else:
            hosts = await repo.get_all(offset=offset, limit=limit)

        result = [_host_to_dict(h) for h in hosts]

        # Apply OS filter in Python if needed.
        if os_filter:
            result = [
                h for h in result
                if h.get("os") and os_filter.lower() in h["os"].lower()
            ]

        return result[offset: offset + limit] if search or domain or dc_only else result


@router.get(
    "/{host_id}",
    response_model=HostInfo,
    summary="Get host details",
    dependencies=[Depends(require_scope("read"))],
)
async def get_host(
    host_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Return detailed host information including services."""
    from winxploit.database.repository import HostRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = HostRepository(session)
        host = await repo.get_by_id(host_id)
        if host is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Host not found: {host_id}",
            )
        return _host_to_dict(host)


@router.post(
    "",
    response_model=HostInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Add a host",
    dependencies=[Depends(require_scope("write"))],
)
async def create_host(
    body: HostCreateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Add a new host to the database."""
    from winxploit.database.repository import HostRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = HostRepository(session)

        # Check for duplicates.
        existing = await repo.find_by_ip(body.ip)
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Host with IP {body.ip} already exists (id={existing.id}).",
            )

        kwargs = body.model_dump(exclude_none=True)
        host = await repo.create(**kwargs)
        await session.commit()

        # Publish event.
        if _event_bus is not None:
            with contextlib.suppress(Exception):
                await _event_bus.publish(
                    "host.discovered",
                    data={"host_id": host.id, "ip": host.ip},
                    source="api",
                )

        return _host_to_dict(host)


@router.put(
    "/{host_id}",
    response_model=HostInfo,
    summary="Update a host",
    dependencies=[Depends(require_scope("write"))],
)
async def update_host(
    host_id: int,
    body: HostUpdateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Update fields on an existing host."""
    from winxploit.database.repository import HostRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = HostRepository(session)

        updates = body.model_dump(exclude_none=True)
        if not updates:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No fields to update.",
            )

        host = await repo.update_by_id(host_id, **updates)
        if host is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Host not found: {host_id}",
            )
        await session.commit()
        return _host_to_dict(host)


@router.delete(
    "/{host_id}",
    response_model=StatusResponse,
    summary="Delete a host",
    dependencies=[Depends(require_scope("write"))],
)
async def delete_host(
    host_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Delete a host and all associated data (cascade)."""
    from winxploit.database.repository import HostRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = HostRepository(session)
        deleted = await repo.delete_by_id(host_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Host not found: {host_id}",
            )
        await session.commit()
        return {"ok": True, "message": f"Host {host_id} deleted."}
