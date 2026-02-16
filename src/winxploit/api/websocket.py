"""
winxploit.api.websocket - WebSocket Event Streaming
=====================================================

Bridges the framework :class:`~winxploit.core.event_bus.EventBus` to
WebSocket clients so that UI dashboards and automation scripts can
receive real-time events without polling.

Features
--------
* Multiple concurrent WebSocket connections.
* Per-connection event-pattern filtering (``fnmatch`` style).
* Automatic heartbeat / ping-pong keep-alive.
* Graceful disconnect handling.

Endpoint: ``/ws/events``

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

logger = logging.getLogger("winxploit.api.websocket")

try:
    from fastapi import APIRouter, WebSocket
    from starlette.websockets import WebSocketState

    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    _HAS_FASTAPI = False

try:
    from winxploit.core.event_bus import Event, EventBus
except ImportError:  # pragma: no cover
    Event = None  # type: ignore[assignment,misc]
    EventBus = None  # type: ignore[assignment,misc]


# ---------------------------------------------------------------------------
# Connection wrapper
# ---------------------------------------------------------------------------


@dataclass
class _WSConnection:
    """Internal bookkeeping for a single WebSocket client."""

    connection_id: str = field(default_factory=lambda: uuid4().hex[:12])
    websocket: Any = None  # WebSocket instance
    patterns: list[str] = field(default_factory=lambda: ["*"])
    connected_at: float = field(default_factory=time.monotonic)
    last_pong: float = field(default_factory=time.monotonic)
    message_count: int = 0

    def matches(self, event_name: str) -> bool:
        """Return ``True`` if any subscribed pattern matches *event_name*."""
        return any(fnmatch.fnmatch(event_name, p) for p in self.patterns)


# ---------------------------------------------------------------------------
# WebSocketManager
# ---------------------------------------------------------------------------


class WebSocketManager:
    """Manages multiple concurrent WebSocket connections and relays events.

    Usage::

        ws_manager = WebSocketManager(event_bus=bus)
        ws_manager.install(app)        # Adds /ws/events route
        await ws_manager.start()       # Begins heartbeat loop
        ...
        await ws_manager.shutdown()

    Args:
        event_bus:          The framework-wide :class:`EventBus` instance.
        heartbeat_interval: Seconds between ping frames.
        heartbeat_timeout:  Seconds after which a non-responding client is dropped.
    """

    def __init__(
        self,
        event_bus: Any = None,
        heartbeat_interval: float = 30.0,
        heartbeat_timeout: float = 60.0,
    ) -> None:
        self._event_bus = event_bus
        self._heartbeat_interval = heartbeat_interval
        self._heartbeat_timeout = heartbeat_timeout
        self._connections: dict[str, _WSConnection] = {}
        self._lock = asyncio.Lock()
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._subscription_id: str | None = None

    # -- Public API ---------------------------------------------------------

    @property
    def connection_count(self) -> int:
        """Number of active WebSocket connections."""
        return len(self._connections)

    async def start(self) -> None:
        """Start the heartbeat loop and subscribe to the event bus."""
        if self._event_bus is not None and EventBus is not None:
            self._subscription_id = self._event_bus.subscribe(
                "*", self._on_event
            )
            logger.info("WebSocketManager subscribed to EventBus (pattern='*').")

        self._heartbeat_task = asyncio.create_task(
            self._heartbeat_loop(), name="ws-heartbeat"
        )
        logger.info("WebSocketManager started (heartbeat=%.0fs).", self._heartbeat_interval)

    async def shutdown(self) -> None:
        """Stop the heartbeat loop and disconnect all clients."""
        if self._heartbeat_task is not None:
            self._heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._heartbeat_task
            self._heartbeat_task = None

        if self._subscription_id and self._event_bus is not None:
            self._event_bus.unsubscribe(self._subscription_id)
            self._subscription_id = None

        async with self._lock:
            for conn in list(self._connections.values()):
                await self._close_connection(conn, reason="Server shutting down")
            self._connections.clear()

        logger.info("WebSocketManager shut down.")

    async def connect(self, websocket: Any) -> _WSConnection:
        """Accept a new WebSocket connection and register it."""
        await websocket.accept()
        conn = _WSConnection(websocket=websocket)

        async with self._lock:
            self._connections[conn.connection_id] = conn

        logger.info(
            "WebSocket client connected: %s (total=%d)",
            conn.connection_id,
            len(self._connections),
        )

        # Send welcome message.
        await self._send_json(conn, {
            "type": "connected",
            "connection_id": conn.connection_id,
            "message": "Connected to Winxploit event stream.",
            "patterns": conn.patterns,
        })

        return conn

    async def disconnect(self, connection_id: str) -> None:
        """Remove a connection from the registry."""
        async with self._lock:
            conn = self._connections.pop(connection_id, None)

        if conn is not None:
            logger.info(
                "WebSocket client disconnected: %s (sent=%d)",
                conn.connection_id,
                conn.message_count,
            )

    async def handle_client(self, websocket: Any) -> None:
        """Main loop for a single WebSocket client.

        Call this from the route handler.  It blocks until the client
        disconnects.
        """
        conn = await self.connect(websocket)
        try:
            while True:
                raw = await websocket.receive_text()
                await self._handle_message(conn, raw)
        except Exception:
            # WebSocketDisconnect or any transport error.
            pass
        finally:
            await self.disconnect(conn.connection_id)

    # -- Broadcasting -------------------------------------------------------

    async def broadcast_event(self, event_data: dict[str, Any]) -> int:
        """Send an event to all connections whose patterns match.

        Returns the number of clients that received the message.
        """
        event_name = event_data.get("name", "")
        sent = 0

        async with self._lock:
            connections = list(self._connections.values())

        for conn in connections:
            if conn.matches(event_name):
                try:
                    await self._send_json(conn, {
                        "type": "event",
                        **event_data,
                    })
                    sent += 1
                except Exception:
                    # Client gone -- will be cleaned up by heartbeat.
                    pass

        return sent

    # -- EventBus bridge ----------------------------------------------------

    async def _on_event(self, event: Any) -> None:
        """Handler registered on the EventBus; relays events to WebSocket clients."""
        if event is None:
            return
        event_data = event.to_dict() if hasattr(event, "to_dict") else {"name": str(event)}
        await self.broadcast_event(event_data)

    # -- Client message handling --------------------------------------------

    async def _handle_message(self, conn: _WSConnection, raw: str) -> None:
        """Process an inbound text message from a WebSocket client."""
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await self._send_json(conn, {
                "type": "error",
                "message": "Invalid JSON.",
            })
            return

        action = msg.get("action", "")

        if action == "subscribe":
            patterns = msg.get("patterns", ["*"])
            if not isinstance(patterns, list):
                patterns = [str(patterns)]
            conn.patterns = patterns
            await self._send_json(conn, {
                "type": "subscribed",
                "patterns": conn.patterns,
            })
            logger.debug("Client %s subscribed to %s", conn.connection_id, conn.patterns)

        elif action == "unsubscribe":
            patterns_to_remove = msg.get("patterns", [])
            if isinstance(patterns_to_remove, list):
                conn.patterns = [p for p in conn.patterns if p not in patterns_to_remove]
            if not conn.patterns:
                conn.patterns = ["*"]
            await self._send_json(conn, {
                "type": "subscribed",
                "patterns": conn.patterns,
            })

        elif action == "ping":
            conn.last_pong = time.monotonic()
            await self._send_json(conn, {"type": "pong"})

        elif action == "pong":
            conn.last_pong = time.monotonic()

        elif action == "get_patterns":
            await self._send_json(conn, {
                "type": "patterns",
                "patterns": conn.patterns,
            })

        elif action == "get_history":
            await self._send_history(conn, msg)

        else:
            await self._send_json(conn, {
                "type": "error",
                "message": f"Unknown action: {action!r}",
            })

    async def _send_history(self, conn: _WSConnection, msg: dict[str, Any]) -> None:
        """Send recent events from the EventBus history buffer."""
        if self._event_bus is None:
            await self._send_json(conn, {
                "type": "error",
                "message": "EventBus not available.",
            })
            return

        pattern = msg.get("pattern", "*")
        limit = min(msg.get("limit", 50), 200)

        events = self._event_bus.get_history(pattern=pattern, limit=limit)
        await self._send_json(conn, {
            "type": "history",
            "events": [e.to_dict() for e in events] if events else [],
            "count": len(events) if events else 0,
        })

    # -- Heartbeat ----------------------------------------------------------

    async def _heartbeat_loop(self) -> None:
        """Periodically ping clients and drop unresponsive ones."""
        try:
            while True:
                await asyncio.sleep(self._heartbeat_interval)
                await self._run_heartbeat()
        except asyncio.CancelledError:
            pass

    async def _run_heartbeat(self) -> None:
        """Single heartbeat pass: ping all clients, prune dead ones."""
        now = time.monotonic()
        to_remove: list[str] = []

        async with self._lock:
            connections = list(self._connections.items())

        for cid, conn in connections:
            # Check for timeout.
            if (now - conn.last_pong) > self._heartbeat_timeout:
                logger.info("WebSocket client %s timed out; dropping.", cid)
                to_remove.append(cid)
                continue

            # Send ping.
            try:
                await self._send_json(conn, {"type": "ping"})
            except Exception:
                to_remove.append(cid)

        # Remove dead connections.
        for cid in to_remove:
            async with self._lock:
                conn = self._connections.pop(cid, None)
            if conn is not None:
                await self._close_connection(conn, reason="Heartbeat timeout")

    # -- Utility ------------------------------------------------------------

    @staticmethod
    async def _send_json(conn: _WSConnection, data: dict[str, Any]) -> None:
        """Send a JSON payload to a single client."""
        if conn.websocket is None:
            return
        try:
            if _HAS_FASTAPI and hasattr(conn.websocket, "application_state"):
                if conn.websocket.application_state != WebSocketState.CONNECTED:
                    return
            await conn.websocket.send_text(json.dumps(data, default=str))
            conn.message_count += 1
        except Exception:
            raise

    @staticmethod
    async def _close_connection(conn: _WSConnection, reason: str = "") -> None:
        """Attempt to close a WebSocket connection gracefully."""
        if conn.websocket is None:
            return
        with contextlib.suppress(Exception):
            await conn.websocket.close(code=1000, reason=reason)


# ---------------------------------------------------------------------------
# Router factory
# ---------------------------------------------------------------------------


def create_websocket_router(ws_manager: WebSocketManager) -> Any:
    """Create a FastAPI router with the ``/ws/events`` endpoint.

    Args:
        ws_manager: The :class:`WebSocketManager` instance.

    Returns:
        A :class:`fastapi.APIRouter`.
    """
    if not _HAS_FASTAPI:
        raise RuntimeError("FastAPI is required for WebSocket support.")

    router = APIRouter(tags=["websocket"])

    @router.websocket("/ws/events")
    async def websocket_events(websocket: WebSocket) -> None:
        """WebSocket endpoint for real-time event streaming.

        Connect to this endpoint and send JSON messages to configure
        event filtering:

        * ``{"action": "subscribe", "patterns": ["module.*"]}``
        * ``{"action": "unsubscribe", "patterns": ["module.*"]}``
        * ``{"action": "ping"}`` / ``{"action": "pong"}``
        * ``{"action": "get_history", "pattern": "*", "limit": 50}``
        """
        await ws_manager.handle_client(websocket)

    return router
