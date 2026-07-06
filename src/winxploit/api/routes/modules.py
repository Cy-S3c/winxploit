"""
winxploit.api.routes.modules - Module Management Routes
=========================================================

Provides REST endpoints for listing, inspecting, and executing
Winxploit modules through the API.

Endpoints
---------
* ``GET  /api/v1/modules``            -- List all loaded modules.
* ``GET  /api/v1/modules/{path:path}``-- Get detailed module info.
* ``POST /api/v1/modules/{path:path}/run``   -- Execute a module.
* ``POST /api/v1/modules/{path:path}/check`` -- Run module check only.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from winxploit.api.auth import APIKey, require_api_key, require_scope
from winxploit.api.schemas import (
    ModuleCheckRequest,
    ModuleCheckResponse,
    ModuleInfo,
    ModuleListItem,
    ModuleRunRequest,
    ModuleRunResponse,
)

logger = logging.getLogger("winxploit.api.routes.modules")

router = APIRouter(prefix="/api/v1/modules", tags=["modules"])

# ---------------------------------------------------------------------------
# Service dependency -- injected at app startup
# ---------------------------------------------------------------------------

_module_registry: Any = None
_session_manager: Any = None
_event_bus: Any = None


def set_module_services(
    registry: Any = None,
    session_manager: Any = None,
    event_bus: Any = None,
) -> None:
    """Inject services into this router module (called from ``app.py``)."""
    global _module_registry, _session_manager, _event_bus
    _module_registry = registry
    _session_manager = session_manager
    _event_bus = event_bus


def _get_registry() -> Any:
    if _module_registry is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Module registry not initialised.",
        )
    return _module_registry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _module_to_list_item(mod: Any) -> dict[str, Any]:
    """Convert a BaseModule instance to a list-item dict."""
    name = getattr(mod, "name", "")
    return {
        "name": name,
        "path": name,
        "description": getattr(mod, "description", ""),
        "opsec_rating": getattr(mod, "opsec_rating", ""),
        "reliability": getattr(mod, "reliability", ""),
        "target_os": getattr(mod, "target_os", []),
    }


def _module_to_info(mod: Any) -> dict[str, Any]:
    """Convert a BaseModule instance to a full-info dict."""
    options = []
    for opt in getattr(mod, "options", {}).values():
        options.append({
            "name": opt.name,
            "description": opt.description,
            "option_type": str(opt.option_type),
            "required": opt.required,
            "default": opt.default,
            "current": opt.current,
            "choices": opt.choices,
        })

    name = getattr(mod, "name", "")
    return {
        "name": name,
        "path": name,
        "description": getattr(mod, "description", ""),
        "authors": getattr(mod, "authors", []),
        "references": getattr(mod, "references", []),
        "mitre_attack": getattr(mod, "mitre_attack", []),
        "target_os": getattr(mod, "target_os", []),
        "required_privileges": getattr(mod, "required_privileges", []),
        "required_access": getattr(mod, "required_access", ""),
        "opsec_rating": getattr(mod, "opsec_rating", ""),
        "opsec_artifacts": getattr(mod, "opsec_artifacts", []),
        "reliability": getattr(mod, "reliability", ""),
        "cleanup_supported": getattr(mod, "cleanup_supported", False),
        "evasion_chain": getattr(mod, "evasion_chain", []),
        "options": options,
    }


def _resolve_module(path: str) -> Any:
    """Look up a module by path in the registry and return an instance."""
    registry = _get_registry()

    # Prefer get_instance() which returns an instantiated module.
    mod = None
    if hasattr(registry, "get_instance"):
        with contextlib.suppress(Exception):
            mod = registry.get_instance(path)

    # Fallback: get the class and instantiate it.
    if mod is None:
        cls = None
        if hasattr(registry, "get"):
            cls = registry.get(path)
        if cls is None and hasattr(registry, "get_module"):
            cls = registry.get_module(path)
        if cls is None and hasattr(registry, "__getitem__"):
            with contextlib.suppress(KeyError, IndexError):
                cls = registry[path]
        if cls is not None:
            # If we got a class, instantiate it.
            if isinstance(cls, type):
                mod = cls()
            else:
                mod = cls

    if mod is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Module not found: {path}",
        )
    return mod


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[ModuleListItem],
    summary="List all modules",
    dependencies=[Depends(require_scope("read"))],
)
async def list_modules(
    search: str | None = Query(None, description="Free-text search across name/description."),
    opsec: str | None = Query(None, description="Filter by OPSEC rating."),
    os_filter: str | None = Query(None, alias="os", description="Filter by target OS."),
    reliability: str | None = Query(None, description="Filter by reliability."),
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """Return a paginated list of loaded modules with optional filters."""
    registry = _get_registry()

    # Gather all modules.
    all_modules: list[Any] = []
    if hasattr(registry, "values"):
        all_modules = list(registry.values())
    elif hasattr(registry, "all_modules"):
        all_modules = list(registry.all_modules())
    elif hasattr(registry, "__iter__"):
        all_modules = list(registry)

    # Apply filters.
    results: list[Any] = []
    for mod in all_modules:
        name = getattr(mod, "name", "")
        desc = getattr(mod, "description", "")

        if search:
            query = search.lower()
            if query not in name.lower() and query not in desc.lower():
                continue

        if opsec and getattr(mod, "opsec_rating", "") != opsec:
            continue

        if os_filter:
            target_os = getattr(mod, "target_os", [])
            if os_filter not in target_os:
                continue

        if reliability and getattr(mod, "reliability", "") != reliability:
            continue

        results.append(mod)

    # Paginate.
    page = results[offset: offset + limit]
    return [_module_to_list_item(m) for m in page]


@router.get(
    "/{path:path}/info",
    response_model=ModuleInfo,
    summary="Get module details",
    dependencies=[Depends(require_scope("read"))],
)
async def get_module_info(
    path: str,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Return detailed metadata, options, and description for a module."""
    mod = _resolve_module(path)
    return _module_to_info(mod)


@router.post(
    "/{path:path}/run",
    response_model=ModuleRunResponse,
    summary="Execute a module",
    dependencies=[Depends(require_scope("execute"))],
)
async def run_module(
    path: str,
    body: ModuleRunRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Execute a module with the provided options.

    Requires a valid session ID if the module needs a session.
    """
    mod = _resolve_module(path)

    # Set options.
    for opt_name, opt_value in body.options.items():
        try:
            mod.set_option(opt_name, opt_value)
        except KeyError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown option: {opt_name}",
            ) from None

    # Validate options.
    errors = mod.validate_options()
    if errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Option validation failed: {'; '.join(errors)}",
        )

    # Resolve session.
    session = None
    if body.session_id is not None and _session_manager is not None:
        session = _session_manager.get(body.session_id)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Session not found: {body.session_id}",
            )

    if session is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Session required. Modules need an active session to a target host. "
                "Create a session first, then provide its ID via the session_id field."
            ),
        )

    # Publish start event.
    if _event_bus is not None:
        with contextlib.suppress(Exception):
            await _event_bus.publish(
                "module.started",
                data={"module": mod.name, "options": body.options},
                source="api",
            )

    # Execute with timeout.
    try:
        result = await asyncio.wait_for(
            mod.run(session),
            timeout=body.timeout,
        )
    except TimeoutError:
        if _event_bus is not None:
            with contextlib.suppress(Exception):
                await _event_bus.publish(
                    "module.failed",
                    data={"module": mod.name, "error": "Timeout"},
                    source="api",
                )
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=f"Module execution timed out after {body.timeout}s.",
        ) from None
    except Exception as exc:
        logger.exception("Module %s execution failed.", path)
        if _event_bus is not None:
            with contextlib.suppress(Exception):
                await _event_bus.publish(
                    "module.failed",
                    data={"module": mod.name, "error": str(exc)},
                    source="api",
                )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Module execution failed: {exc}",
        ) from exc

    # Publish completion event.
    if _event_bus is not None:
        with contextlib.suppress(Exception):
            await _event_bus.publish(
                "module.completed",
                data={"module": mod.name, "success": result.success},
                source="api",
            )

    # Build response.
    result_dict = result.to_dict() if hasattr(result, "to_dict") else {"success": False}
    return result_dict


@router.post(
    "/{path:path}/check",
    response_model=ModuleCheckResponse,
    summary="Run module check",
    dependencies=[Depends(require_scope("execute"))],
)
async def check_module(
    path: str,
    body: ModuleCheckRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Run only the module's check method (non-destructive probe)."""
    mod = _resolve_module(path)

    # Set options.
    for opt_name, opt_value in body.options.items():
        try:
            mod.set_option(opt_name, opt_value)
        except KeyError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown option: {opt_name}",
            ) from None

    # Resolve session.
    session = None
    if body.session_id is not None and _session_manager is not None:
        session = _session_manager.get(body.session_id)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Session not found: {body.session_id}",
            )

    if session is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Session required. Modules need an active session to a target host. "
                "Create a session first, then provide its ID via the session_id field."
            ),
        )

    try:
        check_result = await mod.check(session)
    except Exception as exc:
        logger.exception("Module %s check failed.", path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Module check failed: {exc}",
        ) from exc

    result_dict = (
        check_result.to_dict()
        if hasattr(check_result, "to_dict")
        else {
            "vulnerable": getattr(check_result, "vulnerable", False),
            "confidence": getattr(check_result, "confidence", 0.0),
            "details": getattr(check_result, "details", ""),
            "requirements": getattr(check_result, "requirements", []),
        }
    )
    return result_dict
