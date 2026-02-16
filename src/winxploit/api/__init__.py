"""
winxploit.api - REST API & WebSocket Layer
============================================

Provides the complete HTTP/WebSocket API for programmatic access to the
Winxploit framework.  This package includes:

* :mod:`~winxploit.api.app`       -- FastAPI application factory.
* :mod:`~winxploit.api.auth`      -- API key authentication & authorization.
* :mod:`~winxploit.api.schemas`   -- Pydantic request/response models.
* :mod:`~winxploit.api.websocket` -- Real-time event streaming via WebSocket.
* :mod:`~winxploit.api.client`    -- Async Python client for the REST API.
* :mod:`~winxploit.api.routes`    -- Route definitions for all endpoints.

Quick start::

    from winxploit.api import create_app, WinxploitClient

    # Server
    app = create_app({"db_url": "sqlite+aiosqlite:///data.db"})

    # Client
    async with WinxploitClient("http://localhost:8666", api_key="wxp_...") as c:
        modules = await c.modules.list()

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

__all__: list[str] = []

# App factory.
try:
    from winxploit.api.app import create_app  # noqa: F401

    __all__.append("create_app")
except ImportError:
    pass

# Auth layer.
try:
    from winxploit.api.auth import APIKey, APIKeyManager, require_api_key, require_scope  # noqa: F401

    __all__.extend(["APIKeyManager", "APIKey", "require_api_key", "require_scope"])
except ImportError:
    pass

# Schemas.
try:
    from winxploit.api.schemas import (  # noqa: F401
        APIKeyCreateRequest,
        APIKeyInfo,
        CredentialCreateRequest,
        CredentialInfo,
        HostCreateRequest,
        HostInfo,
        LootInfo,
        ModuleInfo,
        ModuleRunRequest,
        ModuleRunResponse,
        ReportRequest,
        ReportResponse,
        SessionCreateRequest,
        SessionInfo,
        WorkspaceInfo,
    )

    __all__.extend([
        "ModuleInfo",
        "ModuleRunRequest",
        "ModuleRunResponse",
        "SessionInfo",
        "SessionCreateRequest",
        "HostInfo",
        "HostCreateRequest",
        "CredentialInfo",
        "CredentialCreateRequest",
        "WorkspaceInfo",
        "LootInfo",
        "ReportRequest",
        "ReportResponse",
        "APIKeyInfo",
        "APIKeyCreateRequest",
    ])
except ImportError:
    pass

# WebSocket.
try:
    from winxploit.api.websocket import WebSocketManager  # noqa: F401

    __all__.append("WebSocketManager")
except ImportError:
    pass

# Client.
try:
    from winxploit.api.client import APIError, WinxploitClient  # noqa: F401

    __all__.extend(["WinxploitClient", "APIError"])
except ImportError:
    pass
