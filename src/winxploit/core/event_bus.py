"""
winxploit.core.event_bus - Asynchronous Event Bus
==================================================

Provides a framework-wide publish/subscribe event system.  Components
publish typed :class:`Event` objects on named channels and any number of
async handlers can subscribe -- including via wildcard patterns such as
``"module.*"`` or ``"*"``.

Key features:

* Fully asynchronous handlers (``async def handler(event)``).
* Wildcard subscriptions using ``fnmatch``-style patterns.
* Built-in event history with optional replay on late subscription.
* Thread-safe subscription management.

Usage::

    bus = EventBus()

    async def on_cred(event: Event) -> None:
        print(f"Found credential: {event.data}")

    bus.subscribe("credential.found", on_cred)
    await bus.publish("credential.found", data={"user": "admin"})
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

logger = logging.getLogger("winxploit.core.event_bus")

# Type alias for event handlers.
EventHandler = Callable[["Event"], Awaitable[None]]


# ---------------------------------------------------------------------------
# Event
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Event:
    """An immutable event that travels through the :class:`EventBus`.

    Attributes:
        name:       Dot-delimited event name (e.g. ``"module.completed"``).
        data:       Arbitrary payload dictionary.
        timestamp:  UTC time the event was created.
        event_id:   Unique identifier for this event instance.
        source:     Optional label identifying the publisher.
    """

    name: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    event_id: str = field(default_factory=lambda: uuid4().hex)
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialise the event to a JSON-safe dictionary."""
        return {
            "name": self.name,
            "data": self.data,
            "timestamp": self.timestamp.isoformat(),
            "event_id": self.event_id,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Event:
        """Reconstruct an :class:`Event` from a dictionary."""
        return cls(
            name=raw["name"],
            data=raw.get("data", {}),
            timestamp=datetime.fromisoformat(raw["timestamp"])
            if "timestamp" in raw
            else datetime.now(UTC),
            event_id=raw.get("event_id", uuid4().hex),
            source=raw.get("source", ""),
        )


# ---------------------------------------------------------------------------
# Subscription
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Subscription:
    """Internal record of a single subscriber."""

    pattern: str
    handler: EventHandler
    subscription_id: str = field(default_factory=lambda: uuid4().hex)


# ---------------------------------------------------------------------------
# EventBus
# ---------------------------------------------------------------------------


class EventBus:
    """Asynchronous publish/subscribe event bus.

    Args:
        history_limit: Maximum number of events to retain in the history
            ring buffer.  Set to ``0`` to disable history.
    """

    # Well-known event names (non-exhaustive, used for documentation / IDE
    # auto-complete; any string is valid as an event name).
    MODULE_STARTED = "module.started"
    MODULE_COMPLETED = "module.completed"
    MODULE_FAILED = "module.failed"
    CREDENTIAL_FOUND = "credential.found"
    SESSION_OPENED = "session.opened"
    SESSION_CLOSED = "session.closed"
    ARTIFACT_CREATED = "artifact.created"
    HOST_DISCOVERED = "host.discovered"
    SERVICE_DISCOVERED = "service.discovered"
    WORKSPACE_SWITCHED = "workspace.switched"
    OPSEC_WARNING = "opsec.warning"

    def __init__(self, history_limit: int = 5000) -> None:
        self._subscriptions: list[_Subscription] = []
        self._lock: threading.Lock = threading.Lock()
        self._history: list[Event] = []
        self._history_limit: int = history_limit

    # -- Subscribe / Unsubscribe --------------------------------------------

    def subscribe(
        self,
        pattern: str,
        handler: EventHandler,
        *,
        replay: bool = False,
    ) -> str:
        """Register *handler* for events matching *pattern*.

        Args:
            pattern: An event name or ``fnmatch`` wildcard pattern.
                     Examples: ``"module.completed"``, ``"module.*"``, ``"*"``.
            handler: An async callable ``(Event) -> None``.
            replay:  If ``True``, immediately schedule the handler for every
                     matching event already in the history buffer.

        Returns:
            A subscription ID that can be passed to :meth:`unsubscribe`.
        """
        sub = _Subscription(pattern=pattern, handler=handler)
        with self._lock:
            self._subscriptions.append(sub)

        if replay:
            matching = self._history_for_pattern(pattern)
            if matching:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = None
                if loop is not None and loop.is_running():
                    for evt in matching:
                        loop.create_task(self._safe_dispatch(handler, evt))
                else:
                    logger.debug(
                        "Replay requested but no running event loop; skipping %d events",
                        len(matching),
                    )

        logger.debug("Subscribed handler %s to pattern %r (id=%s)", handler, pattern, sub.subscription_id)
        return sub.subscription_id

    def unsubscribe(self, subscription_id: str) -> bool:
        """Remove a subscription by its ID.

        Returns:
            ``True`` if the subscription was found and removed, ``False``
            otherwise.
        """
        with self._lock:
            for i, sub in enumerate(self._subscriptions):
                if sub.subscription_id == subscription_id:
                    del self._subscriptions[i]
                    logger.debug("Unsubscribed %s", subscription_id)
                    return True
        return False

    def unsubscribe_all(self, pattern: str | None = None) -> int:
        """Remove all subscriptions, optionally filtered by pattern.

        Args:
            pattern: If given, only subscriptions with *exactly* this pattern
                     are removed.

        Returns:
            Number of subscriptions removed.
        """
        with self._lock:
            if pattern is None:
                count = len(self._subscriptions)
                self._subscriptions.clear()
            else:
                before = len(self._subscriptions)
                self._subscriptions = [
                    s for s in self._subscriptions if s.pattern != pattern
                ]
                count = before - len(self._subscriptions)
        return count

    # -- Publish -------------------------------------------------------------

    async def publish(
        self,
        name: str,
        *,
        data: dict[str, Any] | None = None,
        source: str = "",
    ) -> Event:
        """Publish an event and await all matching handlers.

        Args:
            name:   Dot-delimited event name.
            data:   Payload dictionary.
            source: Label for the publisher.

        Returns:
            The :class:`Event` that was published.
        """
        event = Event(name=name, data=data or {}, source=source)
        return await self.publish_event(event)

    async def publish_event(self, event: Event) -> Event:
        """Publish a pre-built :class:`Event` and await all matching handlers.

        Args:
            event: The event to publish.

        Returns:
            The same event, for chaining.
        """
        self._record_history(event)

        with self._lock:
            matching_handlers = [
                sub.handler
                for sub in self._subscriptions
                if fnmatch.fnmatch(event.name, sub.pattern)
            ]

        if matching_handlers:
            await asyncio.gather(
                *(self._safe_dispatch(h, event) for h in matching_handlers)
            )

        return event

    def publish_nowait(
        self,
        name: str,
        *,
        data: dict[str, Any] | None = None,
        source: str = "",
    ) -> Event:
        """Publish an event without awaiting handlers.

        Creates an ``asyncio.Task`` for the dispatch so it happens in the
        background.  Useful when called from synchronous code that has a
        running event loop.

        Returns:
            The :class:`Event` that was published.
        """
        event = Event(name=name, data=data or {}, source=source)
        self._record_history(event)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.warning(
                "publish_nowait called without a running event loop; "
                "event %r will not be dispatched",
                name,
            )
            return event

        with self._lock:
            matching_handlers = [
                sub.handler
                for sub in self._subscriptions
                if fnmatch.fnmatch(event.name, sub.pattern)
            ]

        for handler in matching_handlers:
            loop.create_task(self._safe_dispatch(handler, event))

        return event

    # -- History -------------------------------------------------------------

    def get_history(
        self,
        pattern: str | None = None,
        limit: int | None = None,
    ) -> list[Event]:
        """Return events from the history buffer.

        Args:
            pattern: Optional ``fnmatch`` pattern to filter events.
            limit:   Maximum number of events to return (most recent first).

        Returns:
            A list of :class:`Event` objects ordered newest-first.
        """
        if pattern is None:
            events = list(reversed(self._history))
        else:
            events = list(reversed(self._history_for_pattern(pattern)))
        if limit is not None:
            events = events[:limit]
        return events

    def clear_history(self) -> int:
        """Remove all events from the history buffer.

        Returns:
            Number of events removed.
        """
        count = len(self._history)
        self._history.clear()
        return count

    # -- Introspection -------------------------------------------------------

    @property
    def subscription_count(self) -> int:
        """Total number of active subscriptions."""
        with self._lock:
            return len(self._subscriptions)

    def subscriptions_for(self, event_name: str) -> list[str]:
        """Return subscription IDs whose pattern matches *event_name*."""
        with self._lock:
            return [
                sub.subscription_id
                for sub in self._subscriptions
                if fnmatch.fnmatch(event_name, sub.pattern)
            ]

    # -- Internal helpers ----------------------------------------------------

    def _record_history(self, event: Event) -> None:
        """Append an event to the ring buffer, evicting old entries."""
        if self._history_limit <= 0:
            return
        self._history.append(event)
        overflow = len(self._history) - self._history_limit
        if overflow > 0:
            del self._history[:overflow]

    def _history_for_pattern(self, pattern: str) -> list[Event]:
        """Return history entries matching a pattern (oldest first)."""
        return [e for e in self._history if fnmatch.fnmatch(e.name, pattern)]

    @staticmethod
    async def _safe_dispatch(handler: EventHandler, event: Event) -> None:
        """Invoke a handler and log any unhandled exceptions."""
        try:
            await handler(event)
        except Exception:
            logger.exception(
                "Unhandled exception in event handler %s for event %r",
                handler,
                event.name,
            )
