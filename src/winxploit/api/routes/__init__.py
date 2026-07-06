"""
winxploit.api.routes - REST API Route Definitions
===================================================

Re-exports all FastAPI routers so that ``app.py`` can import them
from a single location.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

try:
    from winxploit.api.routes.credentials import router as credentials_router
    from winxploit.api.routes.hosts import router as hosts_router
    from winxploit.api.routes.loot import router as loot_router
    from winxploit.api.routes.modules import router as modules_router
    from winxploit.api.routes.reports import router as reports_router
    from winxploit.api.routes.sessions import router as sessions_router
    from winxploit.api.routes.workspaces import router as workspaces_router

    __all__ = [
        "modules_router",
        "sessions_router",
        "hosts_router",
        "credentials_router",
        "workspaces_router",
        "loot_router",
        "reports_router",
    ]
except ImportError:  # pragma: no cover
    # FastAPI not installed -- silently degrade.
    __all__ = []
