"""
winxploit.plugins.hooks - Extended Hook System
================================================

Provides a :class:`HookManager` that enables plugins to register
callbacks at well-defined hook points in the framework lifecycle.
Hooks execute asynchronously and are isolated so that a failing hook
cannot disrupt the framework or other hooks.

Supported hook points:

* ``pre_module_run``       -- Before a module's ``run()`` method.
* ``post_module_run``      -- After a module's ``run()`` method.
* ``on_session_open``      -- When a new session is established.
* ``on_session_close``     -- When a session is closed.
* ``on_credential_found``  -- When a credential is harvested.
* ``on_host_discovered``   -- When a new host is discovered.
* ``on_report_generate``   -- When a report is being generated.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from uuid import uuid4

logger = logging.getLogger("winxploit.plugins.hooks")

# Type alias for hook callbacks.
HookCallback = Callable[..., Awaitable[Any]]


# ---------------------------------------------------------------------------
# Hook point definitions
# ---------------------------------------------------------------------------


class HookPoint(StrEnum):
    """Well-known hook points in the Winxploit framework lifecycle."""

    PRE_MODULE_RUN = "pre_module_run"
    POST_MODULE_RUN = "post_module_run"
    ON_SESSION_OPEN = "on_session_open"
    ON_SESSION_CLOSE = "on_session_close"
    ON_CREDENTIAL_FOUND = "on_credential_found"
    ON_HOST_DISCOVERED = "on_host_discovered"
    ON_REPORT_GENERATE = "on_report_generate"


# All valid hook point names (as a set of strings for fast lookup).
VALID_HOOK_POINTS: frozenset[str] = frozenset(hp.value for hp in HookPoint)


# ---------------------------------------------------------------------------
# Hook registration record
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class HookRegistration:
    """Internal record of a single registered hook callback.

    Attributes:
        hook_point:       The hook point this callback is registered at.
        callback:         The async callback function.
        registration_id:  Unique identifier for this registration.
        plugin_name:      Name of the plugin that registered this hook.
        priority:         Execution priority (lower runs first).
        description:      Human-readable description.
        enabled:          Whether this hook is active.
    """

    hook_point: str
    callback: HookCallback
    registration_id: str = field(default_factory=lambda: uuid4().hex)
    plugin_name: str = ""
    priority: int = 100
    description: str = ""
    enabled: bool = True

    def __repr__(self) -> str:
        state = "enabled" if self.enabled else "disabled"
        return (
            f"<HookRegistration "
            f"point={self.hook_point!r} "
            f"plugin={self.plugin_name!r} "
            f"priority={self.priority} "
            f"{state}>"
        )


@dataclass(slots=True)
class HookResult:
    """Result from executing a single hook callback.

    Attributes:
        registration_id:  Which hook registration produced this result.
        plugin_name:      Plugin that owns the hook.
        hook_point:       The hook point.
        success:          Whether the callback completed without error.
        return_value:     Value returned by the callback (if any).
        error:            Error message if the callback failed.
        duration_ms:      Execution time in milliseconds.
    """

    registration_id: str
    plugin_name: str
    hook_point: str
    success: bool = True
    return_value: Any = None
    error: str = ""
    duration_ms: float = 0.0


@dataclass(slots=True)
class HookEmitResult:
    """Aggregated result from emitting a hook across all registrations.

    Attributes:
        hook_point:    The hook point that was emitted.
        results:       Individual results from each hook callback.
        total_hooks:   Total number of hooks invoked.
        failed_hooks:  Number of hooks that raised exceptions.
        total_ms:      Total wall-clock time for all hook executions.
    """

    hook_point: str
    results: list[HookResult] = field(default_factory=list)
    total_hooks: int = 0
    failed_hooks: int = 0
    total_ms: float = 0.0

    @property
    def all_succeeded(self) -> bool:
        return self.failed_hooks == 0


# ---------------------------------------------------------------------------
# HookManager
# ---------------------------------------------------------------------------


class HookManager:
    """Manage and execute plugin hooks at framework lifecycle points.

    The :class:`HookManager` is the central registry for hook callbacks.
    Plugins register callbacks via :meth:`register_hook`, and the
    framework triggers them via :meth:`emit_hook`.

    Hooks are executed asynchronously.  Each callback is isolated so that
    an exception in one hook does not affect others.  Callbacks are
    invoked in priority order (lower priority number executes first).

    Usage::

        manager = HookManager()

        async def on_cred_found(**kwargs):
            print(f"Credential found: {kwargs}")

        manager.register_hook(
            "on_credential_found",
            on_cred_found,
            plugin_name="my-plugin",
        )

        result = await manager.emit_hook(
            "on_credential_found",
            username="admin",
            hash="aad3b435...",
        )
    """

    def __init__(self) -> None:
        self._hooks: dict[str, list[HookRegistration]] = {
            hp.value: [] for hp in HookPoint
        }
        self._lock = threading.Lock()
        self._execution_log: list[HookEmitResult] = []

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register_hook(
        self,
        hook_point: str,
        callback: HookCallback,
        *,
        plugin_name: str = "",
        priority: int = 100,
        description: str = "",
    ) -> str:
        """Register a callback at a hook point.

        Args:
            hook_point:   One of the :class:`HookPoint` values.
            callback:     An async callable.  Will receive keyword
                          arguments from :meth:`emit_hook`.
            plugin_name:  Name of the registering plugin.
            priority:     Execution order (lower = earlier).  Default 100.
            description:  Human-readable description.

        Returns:
            A registration ID that can be used to unregister the hook.

        Raises:
            ValueError: If *hook_point* is not a recognised hook point.
            TypeError:  If *callback* is not callable.
        """
        if hook_point not in VALID_HOOK_POINTS:
            raise ValueError(
                f"Unknown hook point: {hook_point!r}. "
                f"Valid points: {', '.join(sorted(VALID_HOOK_POINTS))}"
            )
        if not callable(callback):
            raise TypeError(f"Hook callback must be callable, got {type(callback)!r}")

        registration = HookRegistration(
            hook_point=hook_point,
            callback=callback,
            plugin_name=plugin_name,
            priority=priority,
            description=description,
        )

        with self._lock:
            self._hooks[hook_point].append(registration)
            # Keep sorted by priority
            self._hooks[hook_point].sort(key=lambda r: r.priority)

        logger.info(
            "Hook registered: %s at %s (priority=%d, id=%s)",
            plugin_name or "<anonymous>",
            hook_point,
            priority,
            registration.registration_id,
        )
        return registration.registration_id

    def unregister_hook(self, registration_id: str) -> bool:
        """Remove a hook registration by its ID.

        Args:
            registration_id: The ID returned by :meth:`register_hook`.

        Returns:
            ``True`` if the registration was found and removed.
        """
        with self._lock:
            for hook_point, registrations in self._hooks.items():
                for i, reg in enumerate(registrations):
                    if reg.registration_id == registration_id:
                        del registrations[i]
                        logger.info(
                            "Hook unregistered: %s from %s",
                            registration_id,
                            hook_point,
                        )
                        return True
        return False

    def unregister_plugin_hooks(self, plugin_name: str) -> int:
        """Remove all hooks registered by a specific plugin.

        Args:
            plugin_name: The plugin name.

        Returns:
            Number of hooks removed.
        """
        removed = 0
        with self._lock:
            for hook_point in self._hooks:
                before = len(self._hooks[hook_point])
                self._hooks[hook_point] = [
                    r
                    for r in self._hooks[hook_point]
                    if r.plugin_name != plugin_name
                ]
                removed += before - len(self._hooks[hook_point])

        if removed:
            logger.info(
                "Removed %d hook(s) for plugin: %s", removed, plugin_name
            )
        return removed

    # ------------------------------------------------------------------
    # Enable / Disable
    # ------------------------------------------------------------------

    def enable_hook(self, registration_id: str) -> bool:
        """Enable a previously disabled hook.

        Returns:
            ``True`` if the hook was found and enabled.
        """
        return self._set_hook_enabled(registration_id, True)

    def disable_hook(self, registration_id: str) -> bool:
        """Disable a hook without removing it.

        Returns:
            ``True`` if the hook was found and disabled.
        """
        return self._set_hook_enabled(registration_id, False)

    def _set_hook_enabled(self, registration_id: str, enabled: bool) -> bool:
        with self._lock:
            for registrations in self._hooks.values():
                for reg in registrations:
                    if reg.registration_id == registration_id:
                        reg.enabled = enabled
                        return True
        return False

    # ------------------------------------------------------------------
    # Emission
    # ------------------------------------------------------------------

    async def emit_hook(
        self, hook_point: str, **kwargs: Any
    ) -> HookEmitResult:
        """Emit a hook, invoking all registered callbacks.

        Callbacks are invoked in priority order.  Each callback is
        isolated; exceptions are caught, logged, and recorded but do
        not prevent subsequent callbacks from running.

        Args:
            hook_point: The hook point to emit.
            **kwargs:   Keyword arguments passed to each callback.

        Returns:
            A :class:`HookEmitResult` with individual callback results.

        Raises:
            ValueError: If *hook_point* is not recognised.
        """
        if hook_point not in VALID_HOOK_POINTS:
            raise ValueError(f"Unknown hook point: {hook_point!r}")

        with self._lock:
            registrations = [
                r for r in self._hooks.get(hook_point, []) if r.enabled
            ]

        emit_result = HookEmitResult(
            hook_point=hook_point,
            total_hooks=len(registrations),
        )

        if not registrations:
            return emit_result

        logger.debug(
            "Emitting hook %s to %d callback(s)",
            hook_point,
            len(registrations),
        )

        import time

        overall_start = time.monotonic()

        for reg in registrations:
            hook_start = time.monotonic()
            result = HookResult(
                registration_id=reg.registration_id,
                plugin_name=reg.plugin_name,
                hook_point=hook_point,
            )

            try:
                ret = await reg.callback(**kwargs)
                result.return_value = ret
                result.success = True
            except Exception as exc:
                result.success = False
                result.error = f"{type(exc).__name__}: {exc}"
                emit_result.failed_hooks += 1
                logger.error(
                    "Hook callback failed: %s at %s -- %s",
                    reg.plugin_name or reg.registration_id,
                    hook_point,
                    exc,
                )

            result.duration_ms = (time.monotonic() - hook_start) * 1000
            emit_result.results.append(result)

        emit_result.total_ms = (time.monotonic() - overall_start) * 1000

        # Record for introspection
        self._execution_log.append(emit_result)
        # Keep log bounded
        if len(self._execution_log) > 1000:
            self._execution_log = self._execution_log[-500:]

        return emit_result

    async def emit_hook_concurrent(
        self, hook_point: str, **kwargs: Any
    ) -> HookEmitResult:
        """Emit a hook with concurrent callback execution.

        Unlike :meth:`emit_hook`, all callbacks run concurrently via
        ``asyncio.gather``.  Use this when callbacks are independent and
        order does not matter.

        Args:
            hook_point: The hook point to emit.
            **kwargs:   Keyword arguments passed to each callback.

        Returns:
            A :class:`HookEmitResult`.
        """
        if hook_point not in VALID_HOOK_POINTS:
            raise ValueError(f"Unknown hook point: {hook_point!r}")

        with self._lock:
            registrations = [
                r for r in self._hooks.get(hook_point, []) if r.enabled
            ]

        emit_result = HookEmitResult(
            hook_point=hook_point,
            total_hooks=len(registrations),
        )

        if not registrations:
            return emit_result

        import time

        overall_start = time.monotonic()

        async def _run_one(reg: HookRegistration) -> HookResult:
            hook_start = time.monotonic()
            result = HookResult(
                registration_id=reg.registration_id,
                plugin_name=reg.plugin_name,
                hook_point=hook_point,
            )
            try:
                ret = await reg.callback(**kwargs)
                result.return_value = ret
                result.success = True
            except Exception as exc:
                result.success = False
                result.error = f"{type(exc).__name__}: {exc}"
                logger.error(
                    "Hook callback failed (concurrent): %s -- %s",
                    reg.plugin_name or reg.registration_id,
                    exc,
                )
            result.duration_ms = (time.monotonic() - hook_start) * 1000
            return result

        results = await asyncio.gather(
            *(_run_one(reg) for reg in registrations),
            return_exceptions=False,
        )

        for r in results:
            emit_result.results.append(r)
            if not r.success:
                emit_result.failed_hooks += 1

        emit_result.total_ms = (time.monotonic() - overall_start) * 1000
        self._execution_log.append(emit_result)

        return emit_result

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def list_hooks(
        self, hook_point: str | None = None
    ) -> list[HookRegistration]:
        """List all registered hooks, optionally filtered by hook point.

        Args:
            hook_point: If given, only return hooks for this point.

        Returns:
            A list of :class:`HookRegistration` objects.
        """
        with self._lock:
            if hook_point is not None:
                return list(self._hooks.get(hook_point, []))
            result: list[HookRegistration] = []
            for registrations in self._hooks.values():
                result.extend(registrations)
            return result

    def hook_count(self, hook_point: str | None = None) -> int:
        """Return the number of registered hooks.

        Args:
            hook_point: If given, count only hooks at this point.
        """
        with self._lock:
            if hook_point is not None:
                return len(self._hooks.get(hook_point, []))
            return sum(len(regs) for regs in self._hooks.values())

    def get_execution_log(
        self, limit: int = 50
    ) -> list[HookEmitResult]:
        """Return recent hook execution results.

        Args:
            limit: Maximum number of entries to return.

        Returns:
            A list of :class:`HookEmitResult` objects, newest first.
        """
        return list(reversed(self._execution_log[-limit:]))

    def clear_execution_log(self) -> int:
        """Clear the execution log.

        Returns:
            Number of entries cleared.
        """
        count = len(self._execution_log)
        self._execution_log.clear()
        return count

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    def clear_all(self) -> int:
        """Remove all hook registrations.

        Returns:
            Total number of hooks removed.
        """
        total = 0
        with self._lock:
            for hook_point in self._hooks:
                total += len(self._hooks[hook_point])
                self._hooks[hook_point] = []
        logger.info("Cleared all hooks (%d total)", total)
        return total

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        total = self.hook_count()
        return f"<HookManager hooks={total}>"

    def format_hooks_table(self) -> str:
        """Return a human-readable table of all registered hooks."""
        lines: list[str] = []
        lines.append(f"{'Hook Point':<25} {'Plugin':<20} {'Priority':<10} {'Status':<10}")
        lines.append("-" * 65)

        with self._lock:
            for hook_point in sorted(self._hooks):
                for reg in self._hooks[hook_point]:
                    status = "enabled" if reg.enabled else "disabled"
                    lines.append(
                        f"{reg.hook_point:<25} "
                        f"{reg.plugin_name or '(anonymous)':<20} "
                        f"{reg.priority:<10} "
                        f"{status:<10}"
                    )

        if len(lines) == 2:
            lines.append("  (no hooks registered)")

        return "\n".join(lines)
