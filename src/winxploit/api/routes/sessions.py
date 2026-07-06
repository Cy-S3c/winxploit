"""
winxploit.api.routes.sessions - Session Management Routes
===========================================================

Provides REST endpoints for creating, inspecting, interacting with,
and closing framework sessions.

Endpoints
---------
* ``GET    /api/v1/sessions``              -- List active sessions.
* ``GET    /api/v1/sessions/{id}``         -- Get session details.
* ``POST   /api/v1/sessions``              -- Create a new session.
* ``POST   /api/v1/sessions/{id}/execute`` -- Execute command in session.
* ``DELETE /api/v1/sessions/{id}``         -- Kill session.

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
    SessionCreateRequest,
    SessionExecuteRequest,
    SessionExecuteResponse,
    SessionInfo,
    StatusResponse,
)

logger = logging.getLogger("winxploit.api.routes.sessions")

router = APIRouter(prefix="/api/v1/sessions", tags=["sessions"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_session_manager: Any = None
_event_bus: Any = None


def set_session_services(
    session_manager: Any = None,
    event_bus: Any = None,
) -> None:
    """Inject services into this router module."""
    global _session_manager, _event_bus
    _session_manager = session_manager
    _event_bus = event_bus


def _get_manager() -> Any:
    if _session_manager is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session manager not initialised.",
        )
    return _session_manager


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _clean_transport(val: Any) -> str:
    """Clean Python enum strings like 'TransportProtocol.WINRM' → 'winrm'."""
    s = str(val or "")
    if "." in s:
        s = s.rsplit(".", 1)[-1]
    return s.lower()


def _session_to_dict(session: Any) -> dict[str, Any]:
    """Convert a Session object to a response dict."""
    created = getattr(session, "created_at", None)
    last = getattr(session, "last_active", None)
    sess_status = getattr(session, "status", None)
    os_info = getattr(session, "os_info", {}) or {}

    created_str = created.isoformat() if isinstance(created, datetime) else str(created or "")
    last_str = last.isoformat() if isinstance(last, datetime) else str(last or "")

    result = {
        "id": getattr(session, "id", 0),
        "host": getattr(session, "host", ""),
        "transport": _clean_transport(getattr(session, "transport_protocol", getattr(session, "transport", ""))),
        "user_context": getattr(session, "user_context", ""),
        "integrity_level": getattr(session, "integrity_level", ""),
        "status": sess_status.value if hasattr(sess_status, "value") else str(sess_status or ""),
        "credential_id": getattr(session, "credential_id", None),
        "created_at": created_str,
        "last_active": last_str,
        "tags": getattr(session, "tags", []),
        "os_info": os_info,
        "privileges": getattr(session, "privileges", []),
    }

    # Frontend alias fields
    result["hostname"] = result.get("host", "")
    result["username"] = result.get("user_context", "")
    result["os"] = os_info.get("name", "") if isinstance(os_info, dict) else str(os_info)
    result["arch"] = os_info.get("architecture", "") if isinstance(os_info, dict) else ""
    result["type"] = result.get("transport", "")
    result["last_seen"] = result.get("last_active", result.get("created_at", ""))

    return result


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[SessionInfo],
    summary="List sessions",
    dependencies=[Depends(require_scope("read"))],
)
async def list_sessions(
    host: str | None = Query(None, description="Filter by host IP/hostname."),
    session_status: str | None = Query(None, alias="status", description="Filter by status."),
    transport: str | None = Query(None, description="Filter by transport protocol."),
    tag: str | None = Query(None, description="Filter by tag."),
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return a list of sessions with optional filters."""
    manager = _get_manager()

    kwargs: dict[str, Any] = {}
    if host is not None:
        kwargs["host"] = host
    if tag is not None:
        kwargs["tag"] = tag

    # The session manager's list_sessions may accept status/protocol as enums.
    if session_status is not None:
        try:
            from winxploit.session.session import SessionStatus
            kwargs["status"] = SessionStatus(session_status)
        except (ImportError, ValueError):
            kwargs["status"] = session_status

    if transport is not None:
        try:
            from winxploit.transport.base import TransportProtocol
            kwargs["protocol"] = TransportProtocol(transport)
        except (ImportError, ValueError):
            pass

    sessions = manager.list_sessions(**kwargs)
    return [_session_to_dict(s) for s in sessions]


@router.get(
    "/{session_id}",
    response_model=SessionInfo,
    summary="Get session details",
    dependencies=[Depends(require_scope("read"))],
)
async def get_session(
    session_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Return detailed information about a specific session."""
    manager = _get_manager()
    session = manager.get(session_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Session not found: {session_id}",
        )
    return _session_to_dict(session)


@router.post(
    "",
    response_model=SessionInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new session",
    dependencies=[Depends(require_scope("execute"))],
)
async def create_session(
    body: SessionCreateRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Create a new session to a target host.

    Requires either a ``credential_id`` referencing the credential store,
    or inline ``username``/``password``/``domain`` fields.
    """
    manager = _get_manager()

    # Build credential object.
    try:
        from winxploit.transport.base import Credential as TransportCredential
        from winxploit.transport.base import TransportProtocol

        protocol = TransportProtocol(body.protocol)

        if body.credential_id is not None:
            # Look up credential from store -- the manager or repository
            # would resolve this.  For now, we pass credential_id through.
            cred = TransportCredential(
                username=body.username or "",
                password=body.password or "",
                domain=body.domain or "",
            )
        else:
            cred = TransportCredential(
                username=body.username or "",
                password=body.password or "",
                domain=body.domain or "",
            )

        # Build config overrides for SSL settings.
        config_overrides: dict[str, Any] = {}
        if body.ssl:
            config_overrides["ssl"] = True
        if body.ssl_verify:
            config_overrides["ssl_verify"] = True

        if body.auto_detect:
            session = await manager.create_session_auto(
                host=body.host,
                credential=cred,
                credential_id=body.credential_id,
                tags=body.tags,
            )
        else:
            session = await manager.create_session(
                host=body.host,
                protocol=protocol,
                credential=cred,
                port=body.port,
                credential_id=body.credential_id,
                tags=body.tags,
                config_overrides=config_overrides if config_overrides else None,
            )

    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Transport layer not available.",
        ) from None
    except Exception as exc:
        logger.exception("Failed to create session to %s", body.host)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Session creation failed: {exc}",
        ) from exc

    # Publish event.
    if _event_bus is not None:
        with contextlib.suppress(Exception):
            await _event_bus.publish(
                "session.opened",
                data={"session_id": session.id, "host": body.host},
                source="api",
            )

    return _session_to_dict(session)


@router.post(
    "/{session_id}/execute",
    response_model=SessionExecuteResponse,
    summary="Execute command in session",
    dependencies=[Depends(require_scope("execute"))],
)
async def execute_in_session(
    session_id: int,
    body: SessionExecuteRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Execute a shell command in the specified session."""
    manager = _get_manager()
    session = manager.get(session_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Session not found: {session_id}",
        )

    try:
        result = await session.execute(body.command, timeout=body.timeout)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Command execution failed in session %d", session_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Command execution failed: {exc}",
        ) from exc

    return {
        "success": getattr(result, "success", True),
        "stdout": getattr(result, "stdout", ""),
        "stderr": getattr(result, "stderr", ""),
        "return_code": getattr(result, "return_code", None),
    }


@router.delete(
    "/{session_id}",
    response_model=StatusResponse,
    summary="Kill session",
    dependencies=[Depends(require_scope("execute"))],
)
async def kill_session(
    session_id: int,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Close and kill a session."""
    manager = _get_manager()
    session = manager.get(session_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Session not found: {session_id}",
        )

    try:
        await manager.close_session(session_id)
    except Exception as exc:
        logger.exception("Failed to close session %d", session_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to close session: {exc}",
        ) from exc

    # Publish event.
    if _event_bus is not None:
        with contextlib.suppress(Exception):
            await _event_bus.publish(
                "session.closed",
                data={"session_id": session_id},
                source="api",
            )

    return {"ok": True, "message": f"Session {session_id} closed."}
