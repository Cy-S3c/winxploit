"""
winxploit.api.app - FastAPI Application Setup
================================================

Creates and configures the Winxploit REST API application.  Includes
router registration, CORS middleware, exception handlers, and
startup/shutdown lifecycle management.

Usage::

    from winxploit.api.app import create_app

    app = create_app(config={
        "host": "127.0.0.1",
        "port": 8666,
        "cors_origins": ["*"],
        "db_url": "sqlite+aiosqlite:///~/.winxploit/default/winxploit.db",
    })

Or from the command line::

    python -m winxploit.api.app

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import sys
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("winxploit.api.app")

try:
    from fastapi import FastAPI, HTTPException, Request, status
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse

    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    _HAS_FASTAPI = False

try:
    import uvicorn

    _HAS_UVICORN = True
except ImportError:  # pragma: no cover
    _HAS_UVICORN = False


# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

_DEFAULT_CONFIG: dict[str, Any] = {
    "host": "127.0.0.1",
    "port": 8666,
    "cors_origins": ["*"],
    "cors_allow_methods": ["*"],
    "cors_allow_headers": ["*"],
    "cors_allow_credentials": True,
    "db_url": None,
    "api_key_file": None,
    "rate_limit_default": 100,
    "debug": False,
    "log_level": "info",
    "title": "Winxploit API",
    "version": "1.1.0",
    "description": (
        "REST API for the Winxploit Windows Privilege Escalation Framework. "
        "Provides programmatic access to modules, sessions, hosts, credentials, "
        "loot, workspaces, and real-time event streaming."
    ),
}


# ---------------------------------------------------------------------------
# Global service references (set during startup)
# ---------------------------------------------------------------------------

_services: dict[str, Any] = {}


def get_services() -> dict[str, Any]:
    """Return the global service registry."""
    return _services


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------


def _build_lifespan(config: dict[str, Any]):
    """Build the FastAPI lifespan context manager."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        """Application startup and shutdown lifecycle."""
        logger.info("Winxploit API starting up...")

        # -- Database --
        db_session_factory = None
        db_url = config.get("db_url")
        if not db_url:
            # Default to SQLite in ~/.winxploit/default/
            from pathlib import Path as _Path
            _db_dir = _Path.home() / ".winxploit" / "default"
            _db_dir.mkdir(parents=True, exist_ok=True)
            db_url = f"sqlite+aiosqlite:///{_db_dir / 'winxploit.db'}"
            logger.info("No database URL provided; defaulting to %s", db_url)

        try:
            from sqlalchemy.ext.asyncio import (
                AsyncSession,
                async_sessionmaker,
                create_async_engine,
            )

            from winxploit.database.models import Base

            engine = create_async_engine(db_url, echo=config.get("debug", False))
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            db_session_factory = async_sessionmaker(
                engine, class_=AsyncSession, expire_on_commit=False
            )
            _services["db_engine"] = engine
            _services["db_session_factory"] = db_session_factory
            logger.info("Database connected: %s", db_url)
        except Exception as exc:
            logger.error("Failed to connect database: %s", exc)

        # -- Event bus --
        event_bus = None
        try:
            from winxploit.core.event_bus import EventBus

            event_bus = EventBus()
            _services["event_bus"] = event_bus
            logger.info("EventBus initialised.")
        except ImportError:
            logger.warning("EventBus not available.")

        # -- Session manager --
        session_manager = None
        try:
            from winxploit.session.manager import SessionManager

            session_manager = SessionManager()
            _services["session_manager"] = session_manager
            session_manager.start_health_checks()
            logger.info("SessionManager initialised.")
        except ImportError:
            logger.warning("SessionManager not available.")

        # -- Module loader / registry --
        module_registry = None
        try:
            from winxploit.core.module_loader import ModuleLoader

            module_registry = ModuleLoader()
            builtin_count = module_registry.load_builtin_modules()
            logger.info("ModuleLoader initialised (%d modules loaded).", builtin_count)
            _services["module_registry"] = module_registry
        except Exception as exc:
            logger.warning("ModuleLoader not available: %s", exc)

        # -- API key manager --
        try:
            from winxploit.api.auth import APIKeyManager, set_key_manager

            key_file = config.get("api_key_file")
            rate_limit = config.get("rate_limit_default", 100)
            key_manager = APIKeyManager(
                key_file=key_file,
                rate_limit_default=rate_limit,
            )
            set_key_manager(key_manager)
            _services["key_manager"] = key_manager
            logger.info(
                "APIKeyManager initialised (%d key(s) loaded).",
                len(key_manager.list_keys(include_inactive=True)),
            )
        except Exception as exc:
            logger.error("Failed to initialise APIKeyManager: %s", exc)

        # -- WebSocket manager --
        ws_manager = None
        try:
            from winxploit.api.websocket import WebSocketManager, create_websocket_router

            ws_manager = WebSocketManager(event_bus=event_bus)
            _services["ws_manager"] = ws_manager

            ws_router = create_websocket_router(ws_manager)
            app.include_router(ws_router)

            await ws_manager.start()
            logger.info("WebSocketManager started.")
        except Exception as exc:
            logger.warning("WebSocket support not available: %s", exc)

        # -- Inject services into route modules --
        _inject_route_services(
            db_session_factory=db_session_factory,
            session_manager=session_manager,
            event_bus=event_bus,
            module_registry=module_registry,
        )

        logger.info("Winxploit API ready.")

        yield

        # -- Shutdown --
        logger.info("Winxploit API shutting down...")

        if ws_manager is not None:
            await ws_manager.shutdown()

        if session_manager is not None:
            try:
                await session_manager.shutdown()
            except Exception as exc:
                logger.warning("SessionManager shutdown error: %s", exc)

        if "db_engine" in _services:
            try:
                await _services["db_engine"].dispose()
            except Exception as exc:
                logger.warning("Database engine disposal error: %s", exc)

        _services.clear()
        logger.info("Winxploit API shut down.")

    return lifespan


def _inject_route_services(
    db_session_factory: Any = None,
    session_manager: Any = None,
    event_bus: Any = None,
    module_registry: Any = None,
) -> None:
    """Push service dependencies into route modules."""
    try:
        from winxploit.api.routes.modules import set_module_services
        set_module_services(
            registry=module_registry,
            session_manager=session_manager,
            event_bus=event_bus,
        )
    except ImportError:
        pass

    try:
        from winxploit.api.routes.sessions import set_session_services
        set_session_services(
            session_manager=session_manager,
            event_bus=event_bus,
        )
    except ImportError:
        pass

    try:
        from winxploit.api.routes.hosts import set_host_services
        set_host_services(
            db_session_factory=db_session_factory,
            event_bus=event_bus,
        )
    except ImportError:
        pass

    try:
        from winxploit.api.routes.credentials import set_credential_services
        set_credential_services(
            db_session_factory=db_session_factory,
            event_bus=event_bus,
        )
    except ImportError:
        pass

    try:
        from winxploit.api.routes.workspaces import set_workspace_services
        set_workspace_services(
            db_session_factory=db_session_factory,
            event_bus=event_bus,
        )
    except ImportError:
        pass

    try:
        from winxploit.api.routes.loot import set_loot_services
        set_loot_services(db_session_factory=db_session_factory)
    except ImportError:
        pass

    try:
        from winxploit.api.routes.reports import set_report_services
        set_report_services(db_session_factory=db_session_factory)
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# Exception handlers
# ---------------------------------------------------------------------------


def _register_exception_handlers(app: FastAPI) -> None:
    """Attach custom exception handlers to the app."""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "status_code": exc.status_code,
                "timestamp": datetime.now(UTC).isoformat(),
                "path": str(request.url.path),
            },
        )

    @app.exception_handler(ValueError)
    async def value_error_handler(request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "detail": str(exc),
                "status_code": 422,
                "timestamp": datetime.now(UTC).isoformat(),
                "path": str(request.url.path),
            },
        )

    @app.exception_handler(KeyError)
    async def key_error_handler(request: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "detail": f"Resource not found: {exc}",
                "status_code": 404,
                "timestamp": datetime.now(UTC).isoformat(),
                "path": str(request.url.path),
            },
        )

    @app.exception_handler(PermissionError)
    async def permission_error_handler(request: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "detail": str(exc),
                "status_code": 403,
                "timestamp": datetime.now(UTC).isoformat(),
                "path": str(request.url.path),
            },
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Internal server error.",
                "status_code": 500,
                "timestamp": datetime.now(UTC).isoformat(),
                "path": str(request.url.path),
            },
        )


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app(config: dict[str, Any] | None = None) -> FastAPI:
    """Create and configure the Winxploit FastAPI application.

    Args:
        config: Configuration dictionary.  Unset keys fall back to
                built-in defaults.

    Returns:
        A fully configured :class:`FastAPI` application instance.
    """
    if not _HAS_FASTAPI:
        raise RuntimeError(
            "FastAPI is required for the API layer. "
            "Install it with: pip install fastapi[standard] uvicorn"
        )

    merged_config = {**_DEFAULT_CONFIG, **(config or {})}

    app = FastAPI(
        title=merged_config["title"],
        version=merged_config["version"],
        description=merged_config["description"],
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=_build_lifespan(merged_config),
    )

    # -- CORS middleware --
    app.add_middleware(
        CORSMiddleware,
        allow_origins=merged_config["cors_origins"],
        allow_credentials=merged_config["cors_allow_credentials"],
        allow_methods=merged_config["cors_allow_methods"],
        allow_headers=merged_config["cors_allow_headers"],
    )

    # -- Exception handlers --
    _register_exception_handlers(app)

    # -- Include REST routers --
    try:
        from winxploit.api.routes.modules import router as modules_router
        app.include_router(modules_router)
    except ImportError:
        logger.warning("Modules router not available.")

    try:
        from winxploit.api.routes.sessions import router as sessions_router
        app.include_router(sessions_router)
    except ImportError:
        logger.warning("Sessions router not available.")

    try:
        from winxploit.api.routes.hosts import router as hosts_router
        app.include_router(hosts_router)
    except ImportError:
        logger.warning("Hosts router not available.")

    try:
        from winxploit.api.routes.credentials import router as credentials_router
        app.include_router(credentials_router)
    except ImportError:
        logger.warning("Credentials router not available.")

    try:
        from winxploit.api.routes.workspaces import router as workspaces_router
        app.include_router(workspaces_router)
    except ImportError:
        logger.warning("Workspaces router not available.")

    try:
        from winxploit.api.routes.loot import router as loot_router
        app.include_router(loot_router)
    except ImportError:
        logger.warning("Loot router not available.")

    try:
        from winxploit.api.routes.reports import router as reports_router
        app.include_router(reports_router)
    except ImportError:
        logger.warning("Reports router not available.")

    # -- Root / health endpoints --
    @app.get("/", tags=["health"])
    async def root() -> dict[str, Any]:
        """Root endpoint returning API metadata."""
        return {
            "name": merged_config["title"],
            "version": merged_config["version"],
            "status": "running",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/health", tags=["health"])
    async def health() -> dict[str, Any]:
        """Health check endpoint."""
        return {
            "status": "healthy",
            "services": {
                name: (obj is not None)
                for name, obj in _services.items()
            },
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/api/v1/status", tags=["health"])
    async def api_status() -> dict[str, Any]:
        """Detailed API status endpoint."""
        from winxploit.api.routes.workspaces import get_active_workspace

        session_mgr = _services.get("session_manager")
        ws_mgr = _services.get("ws_manager")
        module_registry = _services.get("module_registry")

        # Session counts
        total_count = session_mgr.count if session_mgr else 0
        active_count = len(session_mgr.active_sessions) if session_mgr else 0

        # DB-backed counts
        db_factory = _services.get("db_session_factory")
        host_count = 0
        cred_count = 0
        if db_factory:
            try:
                from sqlalchemy import func, select
                from winxploit.database.models import Credential, Host
                async with db_factory() as db_session:
                    host_count = (await db_session.execute(select(func.count(Host.id)))).scalar() or 0
                    cred_count = (await db_session.execute(select(func.count(Credential.id)))).scalar() or 0
            except Exception:
                pass

        return {
            "status": "running",
            "version": merged_config["version"],
            "database_connected": "db_engine" in _services,
            "event_bus_active": "event_bus" in _services,
            "sessions": {"active": active_count, "total": total_count},
            "session_count": total_count,
            "active_sessions": active_count,
            "websocket_connections": ws_mgr.connection_count if ws_mgr else 0,
            "workspace": get_active_workspace(),
            "hosts": host_count,
            "credentials": cred_count,
            "modules": len(module_registry) if module_registry else 0,
            "opsec_level": "STANDARD",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    logger.info("Winxploit API application created (debug=%s).", merged_config["debug"])
    return app


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Run the Winxploit API server from the command line."""
    if not _HAS_UVICORN:
        print(
            "ERROR: uvicorn is required to run the API server. "
            "Install it with: pip install uvicorn",
            file=sys.stderr,
        )
        sys.exit(1)

    import argparse

    parser = argparse.ArgumentParser(description="Winxploit REST API Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8666, help="Bind port (default: 8666)")
    parser.add_argument("--db-url", default=None, help="SQLAlchemy async database URL")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--log-level", default="info", help="Log level (default: info)")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload")
    args = parser.parse_args()

    # Configure logging.
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config = {
        "host": args.host,
        "port": args.port,
        "db_url": args.db_url,
        "debug": args.debug,
        "log_level": args.log_level,
    }

    app = create_app(config)

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
