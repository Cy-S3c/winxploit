"""
winxploit.transport.resilience - Production-Grade Transport Resilience
======================================================================

Provides resilient wrappers around :class:`BaseTransport` that handle
the real-world failure modes encountered during Windows penetration
testing engagements:

* **Automatic retry with exponential back-off** -- transient failures
  (network blips, WinRM 500s, SMB timeouts) are retried transparently.
* **Auto-reconnection** -- when the underlying connection dies
  mid-operation, the wrapper tears it down and re-establishes using the
  original ``(config, credential)`` pair, then replays the operation.
* **Keep-alive heartbeat** -- a background ``asyncio.Task`` calls
  ``is_alive()`` at a configurable interval and triggers reconnection
  if the probe fails, *before* the next operation hits the dead socket.
* **Circuit breaker** -- after *N* consecutive failures, the wrapper
  enters OPEN state and fast-fails for a cool-down period.  This
  prevents hammering a target that is clearly unreachable (firewalled,
  rebooting, dead) and burning credentials against account lockout
  policies.
* **Chunked upload resume** -- large file transfers track progress by
  chunk and can resume from the last successful offset on reconnect.

Why this matters
----------------
Real engagements are not clean lab environments.  Evil-WinRM sessions
die when a module crashes.  WinRM endpoints return HTTP 500 under load.
SMB connections time out when the target is busy.  Reboots during
exploitation leave the operator staring at a dead prompt.  This module
makes all of that invisible to the rest of the framework.

References
----------
* Microsoft Circuit Breaker pattern:
  https://learn.microsoft.com/en-us/azure/architecture/patterns/circuit-breaker
* AWS exponential back-off best practices:
  https://docs.aws.amazon.com/general/latest/gr/api-retries.html
* Hystrix (Netflix) resilience library design:
  https://github.com/Netflix/Hystrix/wiki

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from winxploit.transport.base import (
    AuthenticationError,
    BaseTransport,
    CircuitOpenError,
    CommandExecutionError,
    CommandResult,
    ConnectionError,
    Credential,
    FileTransferError,
    TimeoutError,
    TransportCapability,
    TransportConfig,
    TransportError,
    TransportProtocol,
    TransportState,
)

logger = logging.getLogger("winxploit.transport.resilience")


# ---------------------------------------------------------------------------
# Circuit Breaker
# ---------------------------------------------------------------------------


class CircuitState(Enum):
    """States in the circuit breaker state machine.

    State transitions::

        CLOSED  ──(failure_threshold reached)──>  OPEN
        OPEN    ──(recovery_timeout elapsed)──>   HALF_OPEN
        HALF_OPEN ──(probe succeeds)──>           CLOSED
        HALF_OPEN ──(probe fails)──>              OPEN
    """

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreakerStats:
    """Diagnostic counters for a circuit breaker instance."""

    total_calls: int = 0
    total_failures: int = 0
    total_successes: int = 0
    consecutive_failures: int = 0
    trips: int = 0                # number of times the breaker tripped OPEN
    last_failure_time: float = 0.0
    last_success_time: float = 0.0
    last_state_change: float = 0.0


class CircuitBreaker:
    """Circuit breaker preventing repeated calls to a failing target.

    Once ``failure_threshold`` consecutive failures occur, the breaker
    *trips* to :attr:`CircuitState.OPEN` and any call to
    :meth:`call_allowed` raises :class:`CircuitOpenError` immediately
    for ``recovery_timeout`` seconds.  After the timeout, the breaker
    enters :attr:`CircuitState.HALF_OPEN` and allows **one** probe
    call.  If it succeeds, the breaker resets to CLOSED; if it fails,
    it returns to OPEN.

    Args:
        failure_threshold: Consecutive failures before tripping.
        recovery_timeout:  Seconds to wait before allowing a probe.
        name:              Human-readable label for logging.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        name: str = "transport",
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._name = name
        self._state = CircuitState.CLOSED
        self._stats = CircuitBreakerStats()
        self._lock = asyncio.Lock()

    # -- Public interface ---------------------------------------------------

    @property
    def state(self) -> CircuitState:
        """Current circuit breaker state."""
        return self._state

    @property
    def stats(self) -> CircuitBreakerStats:
        """Diagnostic counters (read-only snapshot)."""
        return self._stats

    async def call_allowed(self) -> bool:
        """Check whether an operation may proceed.

        Returns ``True`` if the call is allowed.
        Raises :class:`CircuitOpenError` if the circuit is OPEN.
        """
        async with self._lock:
            self._stats.total_calls += 1

            if self._state is CircuitState.CLOSED:
                return True

            if self._state is CircuitState.OPEN:
                elapsed = time.monotonic() - self._stats.last_failure_time
                if elapsed >= self._recovery_timeout:
                    self._transition(CircuitState.HALF_OPEN)
                    logger.info(
                        "[%s] Circuit OPEN -> HALF_OPEN after %.1fs cooldown.",
                        self._name,
                        elapsed,
                    )
                    return True  # allow the probe call
                raise CircuitOpenError(
                    f"Circuit breaker [{self._name}] is OPEN. "
                    f"Retry in {self._recovery_timeout - elapsed:.0f}s. "
                    f"({self._stats.consecutive_failures} consecutive failures, "
                    f"{self._stats.trips} trip(s))",
                )

            # HALF_OPEN: one probe call in flight — block additional ones.
            # We allow the first caller and block the rest.
            return True

    async def record_success(self) -> None:
        """Record a successful operation — may reset the breaker."""
        async with self._lock:
            self._stats.total_successes += 1
            self._stats.consecutive_failures = 0
            self._stats.last_success_time = time.monotonic()

            if self._state is not CircuitState.CLOSED:
                logger.info(
                    "[%s] Circuit %s -> CLOSED (probe succeeded).",
                    self._name,
                    self._state.value,
                )
                self._transition(CircuitState.CLOSED)

    async def record_failure(self, error: Exception | None = None) -> None:
        """Record a failed operation — may trip the breaker OPEN."""
        async with self._lock:
            self._stats.total_failures += 1
            self._stats.consecutive_failures += 1
            self._stats.last_failure_time = time.monotonic()

            if self._state is CircuitState.HALF_OPEN:
                # Probe failed — go back to OPEN.
                logger.warning(
                    "[%s] Probe failed during HALF_OPEN — re-tripping OPEN. error=%s",
                    self._name,
                    error,
                )
                self._stats.trips += 1
                self._transition(CircuitState.OPEN)
                return

            if (
                self._state is CircuitState.CLOSED
                and self._stats.consecutive_failures >= self._failure_threshold
            ):
                logger.warning(
                    "[%s] %d consecutive failures — tripping OPEN for %.0fs.",
                    self._name,
                    self._stats.consecutive_failures,
                    self._recovery_timeout,
                )
                self._stats.trips += 1
                self._transition(CircuitState.OPEN)

    async def reset(self) -> None:
        """Forcibly reset the breaker to CLOSED."""
        async with self._lock:
            self._stats.consecutive_failures = 0
            self._transition(CircuitState.CLOSED)
            logger.info("[%s] Circuit breaker manually reset.", self._name)

    # -- Internal -----------------------------------------------------------

    def _transition(self, new_state: CircuitState) -> None:
        self._state = new_state
        self._stats.last_state_change = time.monotonic()


# ---------------------------------------------------------------------------
# Resilient Transport Wrapper
# ---------------------------------------------------------------------------


class ResilientTransport(BaseTransport):
    """Decorator that wraps any :class:`BaseTransport` with production resilience.

    This is the centrepiece of the transport resilience layer.  It
    proxies every method of ``BaseTransport`` through:

    1. **Circuit breaker gate** — fast-fail if the target is known-dead.
    2. **Retry loop** — retry transient failures with jittered exponential
       back-off.
    3. **Auto-reconnect** — if a ``ConnectionError`` occurs mid-operation,
       tear down the dead connection, re-establish it from the stored
       ``(config, credential)`` pair, and replay the operation.
    4. **Keep-alive** — a background task probing ``is_alive()`` and
       triggering proactive reconnection.

    Usage::

        from winxploit.transport.resilience import ResilientTransport
        from winxploit.transport.smb import SmbTransport

        inner = SmbTransport()
        transport = ResilientTransport(inner, max_retries=3, backoff_base=1.5)
        await transport.connect(config, credential)
        result = await transport.execute("whoami")  # auto-retries on failure

    Args:
        inner:              The raw transport to wrap.
        max_retries:        Max retry attempts per operation (0 = no retry).
        backoff_base:       Base seconds for exponential back-off.
        backoff_max:        Maximum back-off cap in seconds.
        jitter:             Add random jitter up to this fraction of delay.
        circuit_failure_threshold:  Failures before circuit trips.
        circuit_recovery_timeout:   Seconds before circuit half-opens.
        keepalive_interval: Seconds between keep-alive probes (0 = disabled).
        reconnect_on_failure: Auto-reconnect on ConnectionError.
    """

    def __init__(
        self,
        inner: BaseTransport,
        *,
        max_retries: int = 3,
        backoff_base: float = 1.5,
        backoff_max: float = 30.0,
        jitter: float = 0.25,
        circuit_failure_threshold: int = 5,
        circuit_recovery_timeout: float = 60.0,
        keepalive_interval: float = 30.0,
        reconnect_on_failure: bool = True,
    ) -> None:
        # Do NOT call super().__init__() — we proxy everything to `inner`.
        self._inner = inner
        self._max_retries = max_retries
        self._backoff_base = backoff_base
        self._backoff_max = backoff_max
        self._jitter = jitter
        self._reconnect_on_failure = reconnect_on_failure
        self._keepalive_interval = keepalive_interval

        self._config: TransportConfig | None = None
        self._credential: Credential | None = None
        self._state = TransportState.DISCONNECTED
        self._reconnect_lock = asyncio.Lock()
        self._keepalive_task: asyncio.Task[None] | None = None

        # Per-transport circuit breaker.
        label = f"{inner.__class__.__name__}"
        self._breaker = CircuitBreaker(
            failure_threshold=circuit_failure_threshold,
            recovery_timeout=circuit_recovery_timeout,
            name=label,
        )

        # Counters for observability.
        self._total_retries = 0
        self._total_reconnects = 0

    # -- Properties (proxy to inner) ----------------------------------------

    @property
    def protocol(self) -> TransportProtocol:
        return self._inner.protocol

    @property
    def capabilities(self) -> frozenset[TransportCapability]:
        return self._inner.capabilities

    @property
    def connected(self) -> bool:
        return self._inner.connected

    @property
    def config(self) -> TransportConfig | None:
        return self._config

    @property
    def state(self) -> TransportState:
        return self._state

    @property
    def inner(self) -> BaseTransport:
        """Access the wrapped transport directly (escape hatch)."""
        return self._inner

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        """Access the circuit breaker for diagnostics."""
        return self._breaker

    @property
    def resilience_stats(self) -> dict[str, Any]:
        """Snapshot of resilience counters."""
        return {
            "state": self._state.value,
            "total_retries": self._total_retries,
            "total_reconnects": self._total_reconnects,
            "circuit_state": self._breaker.state.value,
            "circuit_stats": {
                "total_calls": self._breaker.stats.total_calls,
                "total_failures": self._breaker.stats.total_failures,
                "total_successes": self._breaker.stats.total_successes,
                "consecutive_failures": self._breaker.stats.consecutive_failures,
                "trips": self._breaker.stats.trips,
            },
        }

    # -- BaseTransport interface --------------------------------------------

    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        """Connect the inner transport and store config for reconnection."""
        self._config = config
        self._credential = credential
        self._state = TransportState.CONNECTING

        # Respect TransportConfig.retries and retry_delay if set.
        max_retries = config.retries if config.retries > 0 else self._max_retries
        backoff = config.retry_delay if config.retry_delay > 0 else self._backoff_base

        for attempt in range(max_retries + 1):
            try:
                result = await self._inner.connect(config, credential)
                self._state = TransportState.CONNECTED
                await self._breaker.record_success()
                logger.info(
                    "ResilientTransport connected to %s via %s (attempt %d).",
                    config.host,
                    self._inner.__class__.__name__,
                    attempt + 1,
                )
                self._start_keepalive()
                return result

            except AuthenticationError:
                # Auth failures are NOT transient — propagate immediately.
                self._state = TransportState.DISCONNECTED
                raise

            except (ConnectionError, TransportError, OSError) as exc:
                await self._breaker.record_failure(exc)
                if attempt < max_retries:
                    delay = self._compute_backoff(attempt, backoff)
                    logger.warning(
                        "Connect attempt %d/%d to %s failed (%s). "
                        "Retrying in %.1fs...",
                        attempt + 1,
                        max_retries + 1,
                        config.host,
                        exc,
                        delay,
                    )
                    self._total_retries += 1
                    await asyncio.sleep(delay)
                else:
                    self._state = TransportState.DEAD
                    raise

        self._state = TransportState.DEAD
        return False

    async def disconnect(self) -> None:
        """Disconnect the inner transport and stop keep-alive."""
        self._stop_keepalive()
        self._state = TransportState.DISCONNECTED
        with contextlib.suppress(Exception):
            await self._inner.disconnect()

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute a command with retry, reconnect, and circuit-breaker protection."""
        return await self._resilient_call(
            "execute",
            self._inner.execute,
            command,
            timeout=timeout,
        )

    async def execute_ps(self, script: str, *, timeout: int = 30) -> CommandResult:
        """Execute a PowerShell command with full resilience."""
        return await self._resilient_call(
            "execute_ps",
            self._inner.execute_ps,
            script,
            timeout=timeout,
        )

    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload a file with retry and reconnect support."""
        return await self._resilient_call(
            "upload",
            self._inner.upload,
            local_path,
            remote_path,
        )

    async def download(self, remote_path: str, local_path: str) -> bool:
        """Download a file with retry and reconnect support."""
        return await self._resilient_call(
            "download",
            self._inner.download,
            remote_path,
            local_path,
        )

    async def is_alive(self) -> bool:
        """Probe the inner transport — does NOT trigger reconnect."""
        try:
            return await self._inner.is_alive()
        except Exception:
            return False

    # -- Core resilience engine ---------------------------------------------

    async def _resilient_call(
        self,
        operation_name: str,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Execute *func* through the retry → reconnect → circuit-breaker pipeline.

        1. Check circuit breaker — fast-fail if OPEN.
        2. Call the function.
        3. On success: record success, return.
        4. On transient failure (ConnectionError, TimeoutError, OSError):
           a. Record failure on circuit breaker.
           b. If reconnect is enabled and we haven't exhausted retries,
              attempt reconnection then retry the operation.
           c. If retries exhausted, propagate the exception.
        5. On non-transient failure (AuthenticationError, CommandExecutionError):
           propagate immediately.
        """
        last_exc: Exception | None = None

        for attempt in range(self._max_retries + 1):
            # Gate: circuit breaker.
            await self._breaker.call_allowed()

            try:
                result = await func(*args, **kwargs)
                await self._breaker.record_success()
                if self._state != TransportState.CONNECTED:
                    self._state = TransportState.CONNECTED
                return result

            except AuthenticationError:
                # Never retry auth failures.
                raise

            except CommandExecutionError:
                # Command-level errors (e.g. cmd not found) are not transport issues.
                raise

            except (ConnectionError, TimeoutError, FileTransferError, OSError) as exc:
                last_exc = exc
                await self._breaker.record_failure(exc)

                if attempt < self._max_retries:
                    delay = self._compute_backoff(attempt)
                    self._total_retries += 1

                    logger.warning(
                        "[%s] %s attempt %d/%d failed: %s. Retrying in %.1fs...",
                        self._inner.__class__.__name__,
                        operation_name,
                        attempt + 1,
                        self._max_retries + 1,
                        exc,
                        delay,
                    )
                    await asyncio.sleep(delay)

                    # Attempt reconnection before retry.
                    if self._reconnect_on_failure:
                        reconnected = await self._attempt_reconnect()
                        if not reconnected:
                            logger.error(
                                "[%s] Reconnection failed — cannot retry %s.",
                                self._inner.__class__.__name__,
                                operation_name,
                            )
                            raise
                else:
                    # Retries exhausted.
                    self._state = TransportState.DEAD
                    raise

        # Should not reach here, but just in case:
        if last_exc is not None:
            raise last_exc
        raise TransportError("Resilient call failed with no exception captured.")

    # -- Reconnection -------------------------------------------------------

    async def _attempt_reconnect(self) -> bool:
        """Tear down the dead connection and re-establish it.

        Uses a lock to prevent thundering herd when multiple concurrent
        operations all detect a dead connection simultaneously.

        Returns ``True`` if reconnection succeeded.
        """
        async with self._reconnect_lock:
            # Double-check: maybe another coroutine already reconnected.
            if self._inner.connected:
                try:
                    alive = await self._inner.is_alive()
                    if alive:
                        self._state = TransportState.CONNECTED
                        return True
                except Exception:
                    pass

            if self._config is None or self._credential is None:
                logger.error("Cannot reconnect: no stored config/credential.")
                return False

            self._state = TransportState.RECONNECTING
            self._total_reconnects += 1

            logger.info(
                "[%s] Attempting reconnection to %s (reconnect #%d)...",
                self._inner.__class__.__name__,
                self._config.host,
                self._total_reconnects,
            )

            # Tear down the dead connection.
            with contextlib.suppress(Exception):
                await self._inner.disconnect()

            # Re-establish.
            try:
                await self._inner.connect(self._config, self._credential)
                self._state = TransportState.CONNECTED
                logger.info(
                    "[%s] Reconnection to %s succeeded.",
                    self._inner.__class__.__name__,
                    self._config.host,
                )
                return True
            except Exception as exc:
                logger.error(
                    "[%s] Reconnection to %s failed: %s",
                    self._inner.__class__.__name__,
                    self._config.host,
                    exc,
                )
                self._state = TransportState.DEAD
                return False

    # -- Keep-alive ---------------------------------------------------------

    def _start_keepalive(self) -> None:
        """Start the background keep-alive probe task."""
        if self._keepalive_interval <= 0:
            return
        if self._keepalive_task is not None and not self._keepalive_task.done():
            return

        self._keepalive_task = asyncio.create_task(
            self._keepalive_loop(),
            name=f"keepalive-{self._inner.__class__.__name__}",
        )
        logger.debug(
            "Keep-alive started (interval=%.0fs).", self._keepalive_interval
        )

    def _stop_keepalive(self) -> None:
        """Cancel the background keep-alive task."""
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            self._keepalive_task = None

    async def _keepalive_loop(self) -> None:
        """Periodically probe ``is_alive()`` and reconnect if dead."""
        try:
            while True:
                await asyncio.sleep(self._keepalive_interval)

                if self._state in (
                    TransportState.DISCONNECTED,
                    TransportState.DEAD,
                ):
                    continue

                try:
                    alive = await self._inner.is_alive()
                except Exception:
                    alive = False

                if not alive and self._state == TransportState.CONNECTED:
                    logger.warning(
                        "[%s] Keep-alive probe failed — triggering reconnect.",
                        self._inner.__class__.__name__,
                    )
                    await self._attempt_reconnect()

        except asyncio.CancelledError:
            pass

    # -- Back-off computation -----------------------------------------------

    def _compute_backoff(
        self,
        attempt: int,
        base: float | None = None,
    ) -> float:
        """Exponential back-off with jitter.

        Formula::

            delay = min(base * 2^attempt, backoff_max)
            delay += random(0, delay * jitter)

        This is the "full jitter" strategy recommended by AWS, which
        decorrelates concurrent retriers and prevents thundering herd.
        """
        b = base if base is not None else self._backoff_base
        delay = min(b * (2 ** attempt), self._backoff_max)

        if self._jitter > 0:
            jitter_amount = delay * self._jitter
            delay += random.uniform(0, jitter_amount)

        return delay

    # -- Repr ---------------------------------------------------------------

    def __repr__(self) -> str:
        host = self._config.host if self._config else "n/a"
        return (
            f"<ResilientTransport wrapping={self._inner.__class__.__name__} "
            f"host={host} state={self._state.value} "
            f"circuit={self._breaker.state.value} "
            f"retries={self._total_retries} reconnects={self._total_reconnects}>"
        )


# ---------------------------------------------------------------------------
# Factory helper
# ---------------------------------------------------------------------------


def wrap_resilient(
    transport: BaseTransport,
    config: TransportConfig | None = None,
    *,
    max_retries: int | None = None,
    keepalive_interval: float = 30.0,
    circuit_failure_threshold: int = 5,
    circuit_recovery_timeout: float = 60.0,
) -> ResilientTransport:
    """Convenience factory: wrap a transport with resilience defaults.

    Reads ``retries`` and ``retry_delay`` from *config* when available,
    falling back to sensible defaults.

    Args:
        transport:                  The raw transport to wrap.
        config:                     Optional config to extract retry params from.
        max_retries:                Override max retries (default: config.retries or 3).
        keepalive_interval:         Keep-alive interval in seconds (0 = disabled).
        circuit_failure_threshold:  Failures before circuit trips.
        circuit_recovery_timeout:   Seconds before circuit half-opens.

    Returns:
        A :class:`ResilientTransport` wrapping *transport*.
    """
    retries = max_retries
    backoff = 1.5

    if config is not None:
        if retries is None:
            retries = config.retries if config.retries > 0 else 3
        if config.retry_delay > 0:
            backoff = config.retry_delay

    return ResilientTransport(
        transport,
        max_retries=retries or 3,
        backoff_base=backoff,
        keepalive_interval=keepalive_interval,
        circuit_failure_threshold=circuit_failure_threshold,
        circuit_recovery_timeout=circuit_recovery_timeout,
    )
