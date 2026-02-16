"""
winxploit.api.routes.credentials - Credential Management Routes
=================================================================

Provides REST endpoints for CRUD operations on credentials discovered
during engagements.

Endpoints
---------
* ``GET    /api/v1/credentials``       -- List credentials with filters.
* ``GET    /api/v1/credentials/{id}``  -- Get credential details.
* ``POST   /api/v1/credentials``       -- Add a credential.
* ``DELETE /api/v1/credentials/{id}``  -- Delete a credential.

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
    CredentialCreateRequest,
    CredentialInfo,
    StatusResponse,
)

logger = logging.getLogger("winxploit.api.routes.credentials")

router = APIRouter(prefix="/api/v1/credentials", tags=["credentials"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_db_session_factory: Any = None
_event_bus: Any = None


def set_credential_services(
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


def _cred_to_dict(cred: Any) -> dict[str, Any]:
    """Convert an ORM Credential to a response dict."""
    obtained = getattr(cred, "obtained_at", None)
    return {
        "id": cred.id,
        "cred_type": cred.cred_type,
        "domain": getattr(cred, "domain", None),
        "username": cred.username,
        "value": cred.value,
        "source_module": getattr(cred, "source_module", None),
        "source_session_id": getattr(cred, "source_session_id", None),
        "source_host_id": getattr(cred, "source_host_id", None),
        "obtained_at": obtained.isoformat() if isinstance(obtained, datetime) else None,
        "verified": getattr(cred, "verified", False),
        "verified_protocols": getattr(cred, "verified_protocols", None),
        "admin_on_hosts": getattr(cred, "admin_on_hosts", None),
        "notes": getattr(cred, "notes", None),
        "tags": getattr(cred, "tags", None),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[CredentialInfo],
    summary="List credentials",
    dependencies=[Depends(require_scope("read"))],
)
async def list_credentials(
    cred_type: str | None = Query(None, description="Filter by credential type."),
    username: str | None = Query(None, description="Filter by username."),
    domain: str | None = Query(None, description="Filter by domain."),
    verified_only: bool = Query(False, description="Return only verified credentials."),
    host_id: int | None = Query(None, description="Filter by source host ID."),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return a paginated, filtered list of credentials."""
    from winxploit.database.repository import CredentialRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = CredentialRepository(session)

        if cred_type:
            creds = await repo.find_by_type(cred_type)
        elif username:
            creds = await repo.find_by_username(username, domain=domain)
        elif host_id is not None:
            creds = await repo.find_for_host(host_id)
        elif verified_only:
            creds = await repo.find_verified()
        else:
            creds = await repo.get_all(offset=offset, limit=limit)

        result = [_cred_to_dict(c) for c in creds]

        # Apply domain filter in Python if not already handled.
        if domain and not username:
            result = [
                c for c in result
                if c.get("domain") and domain.lower() in c["domain"].lower()
            ]

        return result[offset: offset + limit] if cred_type or username or host_id or verified_only else result


@router.get(
    "/{cred_id}",
    response_model=CredentialInfo,
    summary="Get credential details",
    dependencies=[Depends(require_scope("read"))],
)
async def get_credential(
    cred_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Return detailed information about a specific credential."""
    from winxploit.database.repository import CredentialRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = CredentialRepository(session)
        cred = await repo.get_by_id(cred_id)
        if cred is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Credential not found: {cred_id}",
            )
        return _cred_to_dict(cred)


@router.post(
    "",
    response_model=CredentialInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Add a credential",
    dependencies=[Depends(require_scope("write"))],
)
async def create_credential(
    body: CredentialCreateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Add a new credential to the database.

    Deduplication is handled automatically -- if a credential with the
    same type, domain, username, and value already exists, it is returned
    instead of creating a duplicate.
    """
    from winxploit.database.repository import CredentialRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = CredentialRepository(session)

        cred, created = await repo.add_credential(
            cred_type=body.cred_type,
            username=body.username,
            value=body.value,
            domain=body.domain,
            source_module=body.source_module,
            source_session_id=body.source_session_id,
            source_host_id=body.source_host_id,
        )

        # Set extra fields if this is a new credential.
        if created and (body.notes or body.tags):
            if body.notes:
                cred.notes = body.notes
            if body.tags:
                cred.tags = body.tags
            await session.flush()
            await session.refresh(cred)

        await session.commit()

        # Publish event.
        if _event_bus is not None and created:
            with contextlib.suppress(Exception):
                await _event_bus.publish(
                    "credential.found",
                    data={
                        "credential_id": cred.id,
                        "cred_type": cred.cred_type,
                        "username": cred.username,
                        "domain": cred.domain,
                    },
                    source="api",
                )

        return _cred_to_dict(cred)


@router.delete(
    "/{cred_id}",
    response_model=StatusResponse,
    summary="Delete a credential",
    dependencies=[Depends(require_scope("write"))],
)
async def delete_credential(
    cred_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Delete a credential by ID."""
    from winxploit.database.repository import CredentialRepository

    db_factory = _get_db()
    async with db_factory() as session:
        repo = CredentialRepository(session)
        deleted = await repo.delete_by_id(cred_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Credential not found: {cred_id}",
            )
        await session.commit()
        return {"ok": True, "message": f"Credential {cred_id} deleted."}
