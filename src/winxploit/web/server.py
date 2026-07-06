"""
winxploit.web.server - Web Portal Application
================================================

Creates and configures the Winxploit web portal by extending the existing
REST API application with static file serving and SPA routing.  The web
portal provides a Brute Ratel C4-inspired command & control interface
for interacting with the framework through a browser.

Usage::

    from winxploit.web.server import create_web_app

    app = create_web_app(config={
        "host": "127.0.0.1",
        "port": 8667,
    })

Or from the command line::

    python -m winxploit.web.server

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger("winxploit.web.server")

try:
    from fastapi import Request
    from starlette.responses import HTMLResponse
    from starlette.staticfiles import StaticFiles

    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    _HAS_FASTAPI = False

try:
    import uvicorn

    _HAS_UVICORN = True
except ImportError:  # pragma: no cover
    _HAS_UVICORN = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

STATIC_DIR = Path(__file__).parent / "static"

# Paths that should NOT be intercepted by the SPA catch-all route.
# These are handled by the API layer, static file mount, or FastAPI docs.
_PASSTHROUGH_PREFIXES = (
    "/api/",
    "/ws/",
    "/static/",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/health",
)


# ---------------------------------------------------------------------------
# Web app factory
# ---------------------------------------------------------------------------


def create_web_app(config: dict[str, Any] | None = None) -> "FastAPI":  # noqa: F821
    """Create the Winxploit web portal application.

    This extends the base API application returned by
    :func:`winxploit.api.app.create_app` with:

    * Static file serving from ``web/static/`` mounted at ``/static``
    * A catch-all SPA route that serves ``index.html`` for any path not
      belonging to the API, WebSocket, static, or documentation endpoints
    * An overridden root ``/`` route that serves the web portal

    Args:
        config: Configuration dictionary forwarded to the underlying
                :func:`~winxploit.api.app.create_app`.  Unset keys fall
                back to built-in defaults.

    Returns:
        A fully configured :class:`FastAPI` application instance with
        the web portal layer on top.
    """
    if not _HAS_FASTAPI:
        raise RuntimeError(
            "FastAPI and Starlette are required for the web portal. "
            "Install them with: pip install fastapi[standard] uvicorn"
        )

    from winxploit.api.app import create_app

    # Merge caller config with web-specific defaults.
    web_defaults: dict[str, Any] = {
        "title": "Winxploit C2 Web Portal",
        "port": 8667,
    }
    merged = {**web_defaults, **(config or {})}

    # Build the base API application.
    app = create_app(merged)

    # -- Mount static files ------------------------------------------------
    if STATIC_DIR.is_dir():
        app.mount(
            "/static",
            StaticFiles(directory=str(STATIC_DIR)),
            name="static",
        )
        logger.info("Static files mounted from %s", STATIC_DIR)
    else:
        logger.warning(
            "Static directory not found at %s; static file serving disabled.",
            STATIC_DIR,
        )

    # -- Read index.html once and cache ------------------------------------
    _index_html_path = STATIC_DIR / "index.html"
    _index_html_content: str | None = None

    if _index_html_path.is_file():
        _index_html_content = _index_html_path.read_text(encoding="utf-8")
        logger.info("Loaded index.html (%d bytes)", len(_index_html_content))
    else:
        logger.warning(
            "index.html not found at %s; SPA routing will return 404.",
            _index_html_path,
        )

    # -- Helper to serve the SPA shell ------------------------------------

    def _serve_index() -> HTMLResponse:
        """Return the SPA index.html or a meaningful error page."""
        if _index_html_content is not None:
            return HTMLResponse(content=_index_html_content, status_code=200)
        return HTMLResponse(
            content=(
                "<html><body><h1>Winxploit Web Portal</h1>"
                "<p>index.html not found. Run the build step or check your "
                "static files directory.</p></body></html>"
            ),
            status_code=404,
        )

    # -- Override the root "/" route ----------------------------------------
    # FastAPI matches routes in registration order.  We need to replace the
    # existing JSON root endpoint with one that serves the web portal.
    # We iterate the existing routes and remove the old "/" GET handler,
    # then register our own.

    _routes_to_remove = []
    for route in app.routes:
        if getattr(route, "path", None) == "/" and hasattr(route, "methods"):
            if "GET" in route.methods:
                _routes_to_remove.append(route)

    for route in _routes_to_remove:
        app.routes.remove(route)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def web_root() -> HTMLResponse:
        """Serve the web portal at the root URL."""
        return _serve_index()

    # -- SPA catch-all route -----------------------------------------------
    # This must be registered AFTER all other routes so FastAPI tries
    # specific routes first.  The path parameter captures everything.

    @app.get("/{full_path:path}", response_class=HTMLResponse, include_in_schema=False)
    async def spa_catch_all(request: Request, full_path: str) -> HTMLResponse:
        """Serve index.html for SPA client-side routing.

        Any path that does not match a known API route, WebSocket endpoint,
        static file, or documentation URL is assumed to be a client-side
        route and receives the SPA shell.
        """
        request_path = request.url.path

        # Let passthrough prefixes fall through to 404 if they somehow
        # reach here (they shouldn't because their routers are mounted
        # first, but this is a safety net).
        for prefix in _PASSTHROUGH_PREFIXES:
            if request_path.startswith(prefix):
                return HTMLResponse(
                    content='{"detail":"Not Found","status_code":404}',
                    status_code=404,
                    media_type="application/json",
                )

        return _serve_index()

    logger.info("Winxploit web portal application created.")
    return app


# ---------------------------------------------------------------------------
# No-auth mode helper
# ---------------------------------------------------------------------------


def _setup_no_auth(app: "FastAPI") -> None:  # noqa: F821
    """Generate a temporary API key with full scopes and inject it into
    the SPA so the browser auto-authenticates.  Only for local use."""
    from winxploit.api.auth import get_key_manager

    manager = get_key_manager()
    _api_key, raw_key = manager.generate_key(
        name="web-portal-auto",
        scopes=["read", "write", "admin", "execute"],
    )
    logger.info(
        "No-auth mode: generated temporary API key (name=web-portal-auto)."
    )

    # The served page embeds a FULL-SCOPE admin API key. --no-auth is a
    # local-only convenience; warn loudly and print the key so the operator
    # knows it is exposed (and can paste it manually instead if preferred).
    logger.warning(
        "No-auth mode serves a full-scope admin API key inside the web page. "
        "Use only on a loopback bind. Temporary key: %s",
        raw_key,
    )

    # Inject a <script> tag that stores the key in localStorage so the SPA
    # auto-authenticates. Encode safely: json.dumps() escapes JS string
    # metacharacters, and the \\u003c/\\u003e/\\u0026 replacements prevent an
    # HTML "</script>" breakout even if the key ever contained one.
    import json

    safe_key = (
        json.dumps(raw_key)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    inject_script = (
        f'<script>localStorage.setItem("wx_api_key", {safe_key})</script>'
    )

    # Override the SPA routes to include the injected key.
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is not None and getattr(endpoint, "__name__", "") in (
            "web_root",
            "spa_catch_all",
        ):
            break

    # Patch the index.html content that _serve_index uses.
    nonlocal_index = STATIC_DIR / "index.html"
    if nonlocal_index.is_file():
        original_html = nonlocal_index.read_text(encoding="utf-8")
        patched_html = original_html.replace("</head>", f"{inject_script}</head>")

        # Replace the serve_index closure by overriding the routes.
        from starlette.responses import HTMLResponse

        @app.get("/", response_class=HTMLResponse, include_in_schema=False)
        async def web_root_noauth() -> HTMLResponse:
            return HTMLResponse(content=patched_html, status_code=200)

        # Remove the ORIGINAL "/" and catch-all routes so the patched
        # (key-injecting) versions actually take effect. FastAPI matches routes
        # in registration order, so without removing "web_root" the un-patched
        # page would keep serving and the SPA would never receive the key.
        routes_to_remove = []
        for route in app.routes:
            ep = getattr(route, "endpoint", None)
            if ep and getattr(ep, "__name__", "") in ("web_root", "spa_catch_all"):
                routes_to_remove.append(route)
        for route in routes_to_remove:
            app.routes.remove(route)

        @app.get("/{full_path:path}", response_class=HTMLResponse, include_in_schema=False)
        async def spa_catch_all_noauth(request: Request, full_path: str) -> HTMLResponse:
            request_path = request.url.path
            for prefix in _PASSTHROUGH_PREFIXES:
                if request_path.startswith(prefix):
                    return HTMLResponse(
                        content='{"detail":"Not Found","status_code":404}',
                        status_code=404,
                        media_type="application/json",
                    )
            return HTMLResponse(content=patched_html, status_code=200)

        logger.info("No-auth mode: API key injected into SPA index.html.")
    else:
        logger.warning("No-auth mode: index.html not found, cannot inject key.")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Run the Winxploit web portal server from the command line."""
    if not _HAS_UVICORN:
        print(
            "ERROR: uvicorn is required to run the web portal server. "
            "Install it with: pip install uvicorn",
            file=sys.stderr,
        )
        sys.exit(1)

    import argparse

    parser = argparse.ArgumentParser(
        description="Winxploit C2 Web Portal Server"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8667,
        help="Bind port (default: 8667)",
    )
    parser.add_argument(
        "--db-url",
        default=None,
        help="SQLAlchemy async database URL",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug mode",
    )
    parser.add_argument(
        "--log-level",
        default="info",
        help="Log level (default: info)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload (development only)",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable API key authentication (generates a temporary key)",
    )
    args = parser.parse_args()

    # Configure logging.
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config: dict[str, Any] = {
        "host": args.host,
        "port": args.port,
        "db_url": args.db_url,
        "debug": args.debug,
        "log_level": args.log_level,
    }

    app = create_web_app(config)

    # If --no-auth is specified, generate a temporary API key with all scopes
    # and inject it into the web portal index.html so the browser uses it
    # automatically.  This is safe for local-only use.
    if args.no_auth:
        _setup_no_auth(app)

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
