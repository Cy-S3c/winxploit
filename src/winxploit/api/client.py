"""
winxploit.api.client - Python Client for the Winxploit REST API
=================================================================

An async HTTP client built on ``httpx`` that mirrors every REST API
endpoint.  Includes WebSocket event streaming support.

Usage::

    from winxploit.api.client import WinxploitClient

    async with WinxploitClient("http://127.0.0.1:8666", api_key="wxp_...") as client:
        modules = await client.modules.list()
        hosts = await client.hosts.list()
        result = await client.modules.run("escalate/potato/godpotato", options={...})

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncGenerator, Callable
from typing import Any

logger = logging.getLogger("winxploit.api.client")

try:
    import httpx

    _HAS_HTTPX = True
except ImportError:  # pragma: no cover
    _HAS_HTTPX = False
    httpx = None  # type: ignore[assignment]

try:
    import websockets  # type: ignore[import-untyped]

    _HAS_WEBSOCKETS = True
except ImportError:  # pragma: no cover
    _HAS_WEBSOCKETS = False
    websockets = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class APIError(Exception):
    """Raised when the API returns a non-2xx status code."""

    def __init__(self, status_code: int, detail: str, response: Any = None) -> None:
        self.status_code = status_code
        self.detail = detail
        self.response = response
        super().__init__(f"[{status_code}] {detail}")


class ConnectionError(Exception):
    """Raised when the client cannot connect to the API."""


# ---------------------------------------------------------------------------
# Resource namespaces
# ---------------------------------------------------------------------------


class _ModulesNamespace:
    """Methods for ``/api/v1/modules`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(
        self,
        search: str | None = None,
        opsec: str | None = None,
        os_filter: str | None = None,
        reliability: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List all modules with optional filters."""
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if search:
            params["search"] = search
        if opsec:
            params["opsec"] = opsec
        if os_filter:
            params["os"] = os_filter
        if reliability:
            params["reliability"] = reliability
        return await self._c._get("/api/v1/modules", params=params)

    async def info(self, path: str) -> dict[str, Any]:
        """Get detailed module information."""
        return await self._c._get(f"/api/v1/modules/{path}/info")

    async def run(
        self,
        path: str,
        options: dict[str, Any] | None = None,
        session_id: int | None = None,
        timeout: int = 300,
    ) -> dict[str, Any]:
        """Execute a module."""
        body: dict[str, Any] = {"options": options or {}, "timeout": timeout}
        if session_id is not None:
            body["session_id"] = session_id
        return await self._c._post(f"/api/v1/modules/{path}/run", json=body)

    async def check(
        self,
        path: str,
        options: dict[str, Any] | None = None,
        session_id: int | None = None,
    ) -> dict[str, Any]:
        """Run a module check."""
        body: dict[str, Any] = {"options": options or {}}
        if session_id is not None:
            body["session_id"] = session_id
        return await self._c._post(f"/api/v1/modules/{path}/check", json=body)


class _SessionsNamespace:
    """Methods for ``/api/v1/sessions`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(
        self,
        host: str | None = None,
        session_status: str | None = None,
        transport: str | None = None,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        """List sessions."""
        params: dict[str, Any] = {}
        if host:
            params["host"] = host
        if session_status:
            params["status"] = session_status
        if transport:
            params["transport"] = transport
        if tag:
            params["tag"] = tag
        return await self._c._get("/api/v1/sessions", params=params)

    async def get(self, session_id: int) -> dict[str, Any]:
        """Get session details."""
        return await self._c._get(f"/api/v1/sessions/{session_id}")

    async def create(
        self,
        host: str,
        protocol: str,
        username: str | None = None,
        password: str | None = None,
        domain: str | None = None,
        credential_id: int | None = None,
        port: int | None = None,
        tags: list[str] | None = None,
        auto_detect: bool = False,
    ) -> dict[str, Any]:
        """Create a new session."""
        body: dict[str, Any] = {
            "host": host,
            "protocol": protocol,
            "auto_detect": auto_detect,
        }
        if username:
            body["username"] = username
        if password:
            body["password"] = password
        if domain:
            body["domain"] = domain
        if credential_id is not None:
            body["credential_id"] = credential_id
        if port is not None:
            body["port"] = port
        if tags:
            body["tags"] = tags
        return await self._c._post("/api/v1/sessions", json=body)

    async def execute(
        self,
        session_id: int,
        command: str,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """Execute a command in a session."""
        return await self._c._post(
            f"/api/v1/sessions/{session_id}/execute",
            json={"command": command, "timeout": timeout},
        )

    async def kill(self, session_id: int) -> dict[str, Any]:
        """Kill (close) a session."""
        return await self._c._delete(f"/api/v1/sessions/{session_id}")


class _HostsNamespace:
    """Methods for ``/api/v1/hosts`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(
        self,
        search: str | None = None,
        domain: str | None = None,
        os_filter: str | None = None,
        dc_only: bool = False,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List hosts."""
        params: dict[str, Any] = {"offset": offset, "limit": limit, "dc_only": dc_only}
        if search:
            params["search"] = search
        if domain:
            params["domain"] = domain
        if os_filter:
            params["os"] = os_filter
        return await self._c._get("/api/v1/hosts", params=params)

    async def get(self, host_id: int) -> dict[str, Any]:
        """Get host details."""
        return await self._c._get(f"/api/v1/hosts/{host_id}")

    async def create(self, ip: str, **kwargs: Any) -> dict[str, Any]:
        """Add a new host."""
        body = {"ip": ip, **kwargs}
        return await self._c._post("/api/v1/hosts", json=body)

    async def update(self, host_id: int, **kwargs: Any) -> dict[str, Any]:
        """Update a host."""
        return await self._c._put(f"/api/v1/hosts/{host_id}", json=kwargs)

    async def delete(self, host_id: int) -> dict[str, Any]:
        """Delete a host."""
        return await self._c._delete(f"/api/v1/hosts/{host_id}")


class _CredentialsNamespace:
    """Methods for ``/api/v1/credentials`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(
        self,
        cred_type: str | None = None,
        username: str | None = None,
        domain: str | None = None,
        verified_only: bool = False,
        host_id: int | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List credentials."""
        params: dict[str, Any] = {
            "offset": offset,
            "limit": limit,
            "verified_only": verified_only,
        }
        if cred_type:
            params["cred_type"] = cred_type
        if username:
            params["username"] = username
        if domain:
            params["domain"] = domain
        if host_id is not None:
            params["host_id"] = host_id
        return await self._c._get("/api/v1/credentials", params=params)

    async def get(self, cred_id: int) -> dict[str, Any]:
        """Get credential details."""
        return await self._c._get(f"/api/v1/credentials/{cred_id}")

    async def create(
        self,
        cred_type: str,
        username: str,
        value: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Add a credential."""
        body = {"cred_type": cred_type, "username": username, "value": value, **kwargs}
        return await self._c._post("/api/v1/credentials", json=body)

    async def delete(self, cred_id: int) -> dict[str, Any]:
        """Delete a credential."""
        return await self._c._delete(f"/api/v1/credentials/{cred_id}")


class _WorkspacesNamespace:
    """Methods for ``/api/v1/workspaces`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(self) -> list[dict[str, Any]]:
        """List workspaces."""
        return await self._c._get("/api/v1/workspaces")

    async def create(self, name: str, **kwargs: Any) -> dict[str, Any]:
        """Create a workspace."""
        body = {"name": name, **kwargs}
        return await self._c._post("/api/v1/workspaces", json=body)

    async def activate(self, name: str) -> dict[str, Any]:
        """Activate a workspace."""
        return await self._c._put(f"/api/v1/workspaces/{name}/activate", json={})

    async def delete(self, name: str) -> dict[str, Any]:
        """Delete a workspace."""
        return await self._c._delete(f"/api/v1/workspaces/{name}")


class _LootNamespace:
    """Methods for ``/api/v1/loot`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def list(
        self,
        loot_type: str | None = None,
        host_id: int | None = None,
        session_id: int | None = None,
        module_name: str | None = None,
        search: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List loot items."""
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if loot_type:
            params["loot_type"] = loot_type
        if host_id is not None:
            params["host_id"] = host_id
        if session_id is not None:
            params["session_id"] = session_id
        if module_name:
            params["module_name"] = module_name
        if search:
            params["search"] = search
        return await self._c._get("/api/v1/loot", params=params)

    async def get(self, loot_id: int) -> dict[str, Any]:
        """Get loot details."""
        return await self._c._get(f"/api/v1/loot/{loot_id}")

    async def create(self, loot_type: str, **kwargs: Any) -> dict[str, Any]:
        """Add a loot item."""
        body = {"loot_type": loot_type, **kwargs}
        return await self._c._post("/api/v1/loot", json=body)

    async def update(self, loot_id: int, **kwargs: Any) -> dict[str, Any]:
        """Update a loot item."""
        return await self._c._put(f"/api/v1/loot/{loot_id}", json=kwargs)

    async def delete(self, loot_id: int) -> dict[str, Any]:
        """Delete a loot item."""
        return await self._c._delete(f"/api/v1/loot/{loot_id}")


class _ReportsNamespace:
    """Methods for ``/api/v1/reports`` endpoints."""

    def __init__(self, client: WinxploitClient) -> None:
        self._c = client

    async def generate_html(self, **kwargs: Any) -> dict[str, Any]:
        """Generate an HTML report."""
        body = {"title": kwargs.pop("title", "Winxploit Engagement Report"), **kwargs}
        return await self._c._post("/api/v1/reports/html", json=body)

    async def generate_pdf(self, **kwargs: Any) -> dict[str, Any]:
        """Generate a PDF report."""
        body = {"title": kwargs.pop("title", "Winxploit Engagement Report"), **kwargs}
        return await self._c._post("/api/v1/reports/pdf", json=body)

    async def generate_json(self, **kwargs: Any) -> dict[str, Any]:
        """Generate a JSON export."""
        body = {"title": kwargs.pop("title", "Winxploit Engagement Report"), **kwargs}
        return await self._c._post("/api/v1/reports/json", json=body)

    async def download(self, report_id: str, output_path: str) -> str:
        """Download a report to a local file.

        Returns the output path.
        """
        response = await self._c._request(
            "GET",
            f"/api/v1/reports/{report_id}/download",
            raw_response=True,
        )
        with open(output_path, "wb") as f:
            f.write(response.content)
        return output_path


# ---------------------------------------------------------------------------
# Main client
# ---------------------------------------------------------------------------


class WinxploitClient:
    """Async Python client for the Winxploit REST API.

    Args:
        base_url:  Base URL of the API server (e.g. ``"http://127.0.0.1:8666"``).
        api_key:   API key string (``"wxp_..."``).
        timeout:   Default request timeout in seconds.
        verify_ssl: Whether to verify TLS certificates.

    Usage::

        async with WinxploitClient("http://localhost:8666", api_key="wxp_...") as client:
            modules = await client.modules.list()
            result = await client.modules.run("some/module", options={"RHOST": "10.0.0.1"})
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8666",
        api_key: str = "",
        timeout: float = 30.0,
        verify_ssl: bool = True,
    ) -> None:
        if not _HAS_HTTPX:
            raise RuntimeError(
                "httpx is required for the API client. "
                "Install it with: pip install httpx"
            )

        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._client: httpx.AsyncClient | None = None

        # Resource namespaces.
        self.modules = _ModulesNamespace(self)
        self.sessions = _SessionsNamespace(self)
        self.hosts = _HostsNamespace(self)
        self.credentials = _CredentialsNamespace(self)
        self.workspaces = _WorkspacesNamespace(self)
        self.loot = _LootNamespace(self)
        self.reports = _ReportsNamespace(self)

    # -- Lifecycle --

    async def connect(self) -> None:
        """Initialise the underlying HTTP client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                timeout=self._timeout,
                verify=self._verify_ssl,
                headers=self._default_headers(),
            )

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> WinxploitClient:
        await self.connect()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    # -- Health --

    async def health(self) -> dict[str, Any]:
        """Check API health."""
        return await self._get("/health")

    async def status(self) -> dict[str, Any]:
        """Get API status."""
        return await self._get("/api/v1/status")

    # -- WebSocket event streaming --

    async def listen_events(
        self,
        patterns: list[str] | None = None,
        callback: Callable[[dict[str, Any]], Any] | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Connect to the WebSocket event stream and yield events.

        Args:
            patterns:  Event patterns to subscribe to (default: ``["*"]``).
            callback:  Optional callback invoked for each event.

        Yields:
            Event dictionaries as they arrive.
        """
        if not _HAS_WEBSOCKETS:
            raise RuntimeError(
                "websockets is required for event streaming. "
                "Install it with: pip install websockets"
            )

        ws_url = self._base_url.replace("http://", "ws://").replace("https://", "wss://")
        ws_url = f"{ws_url}/ws/events"

        extra_headers = {"X-API-Key": self._api_key} if self._api_key else {}

        async with websockets.connect(ws_url, additional_headers=extra_headers) as ws:
            # Subscribe to patterns.
            subscribe_msg = json.dumps({
                "action": "subscribe",
                "patterns": patterns or ["*"],
            })
            await ws.send(subscribe_msg)

            async for raw in ws:
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue

                msg_type = msg.get("type", "")

                if msg_type == "ping":
                    await ws.send(json.dumps({"action": "pong"}))
                    continue

                if msg_type == "event":
                    if callback is not None:
                        result = callback(msg)
                        if asyncio.iscoroutine(result):
                            await result
                    yield msg

    # -- Internal HTTP helpers --

    def _default_headers(self) -> dict[str, str]:
        """Return default request headers."""
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "WinxploitClient/0.1.0",
        }
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        return headers

    async def _ensure_client(self) -> httpx.AsyncClient:
        """Return the active httpx client, connecting if necessary."""
        if self._client is None or self._client.is_closed:
            await self.connect()
        assert self._client is not None
        return self._client

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        raw_response: bool = False,
    ) -> Any:
        """Execute an HTTP request and return the parsed response."""
        client = await self._ensure_client()

        try:
            response = await client.request(
                method,
                path,
                params=params,
                json=json,
            )
        except httpx.ConnectError as exc:
            raise ConnectionError(f"Cannot connect to {self._base_url}: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise ConnectionError(f"Request timed out: {exc}") from exc

        if raw_response:
            if response.status_code >= 400:
                self._raise_for_status(response)
            return response

        if response.status_code >= 400:
            self._raise_for_status(response)

        if response.status_code == 204:
            return {}

        try:
            return response.json()
        except Exception:
            return {"raw": response.text}

    @staticmethod
    def _raise_for_status(response: Any) -> None:
        """Raise an APIError for non-2xx responses."""
        try:
            body = response.json()
            detail = body.get("detail", response.text)
        except Exception:
            detail = response.text or f"HTTP {response.status_code}"
        raise APIError(
            status_code=response.status_code,
            detail=detail,
            response=response,
        )

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Perform a GET request."""
        return await self._request("GET", path, params=params)

    async def _post(self, path: str, json: dict[str, Any] | None = None) -> Any:
        """Perform a POST request."""
        return await self._request("POST", path, json=json)

    async def _put(self, path: str, json: dict[str, Any] | None = None) -> Any:
        """Perform a PUT request."""
        return await self._request("PUT", path, json=json)

    async def _delete(self, path: str) -> Any:
        """Perform a DELETE request."""
        return await self._request("DELETE", path)

    # -- Repr --

    def __repr__(self) -> str:
        return (
            f"<WinxploitClient url={self._base_url!r} "
            f"connected={self._client is not None and not self._client.is_closed}>"
        )
