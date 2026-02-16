"""
winxploit.session.manager - Session lifecycle manager
=====================================================

The :class:`SessionManager` is the single point of entry for creating,
querying, and managing sessions across the framework.  It maintains a
global session registry, drives periodic health checks, and coordinates
with the transport pool and job manager.

Usage::

    from winxploit.session import SessionManager

    mgr = SessionManager()
    session = await mgr.create_session(
        host="10.0.0.5",
        protocol=TransportProtocol.SMB,
        credential=cred,
    )
    result = await session.execute("whoami")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, datetime
from typing import Any

from winxploit.session.job import Job, JobManager, JobStatus
from winxploit.session.session import Session, SessionStatus
from winxploit.transport.base import (
    CommandResult,
    Credential,
    TransportConfig,
    TransportProtocol,
)
from winxploit.transport.factory import (
    TransportFactory,
    TransportPool,
    detect_protocols,
)

logger = logging.getLogger(__name__)


class SessionManager:
    """Central registry and lifecycle controller for sessions.

    Responsibilities
    ----------------
    * Create sessions (establish transport, gather initial info).
    * Maintain a registry indexed by session ID.
    * Periodic health-check loop that marks dead sessions and optionally
      closes them.
    * Multi-protocol routing: execute a command on a session through a
      *different* protocol than the one it was originally opened with.
    * Manage per-session background jobs via :class:`JobManager`.
    * Session tagging and grouping.
    * Session integrity-level upgrades.
    """

    def __init__(
        self,
        *,
        factory: TransportFactory | None = None,
        pool: TransportPool | None = None,
        job_manager: JobManager | None = None,
        health_check_interval: float = 60.0,
        auto_close_dead: bool = False,
    ) -> None:
        self._factory = factory or TransportFactory()
        self._pool = pool or TransportPool(factory=self._factory)
        self._job_manager = job_manager or JobManager()
        self._health_check_interval = health_check_interval
        self._auto_close_dead = auto_close_dead

        self._sessions: dict[int, Session] = {}
        self._next_id: int = 1
        self._lock: asyncio.Lock = asyncio.Lock()

        # Background health-check task.
        self._health_task: asyncio.Task[None] | None = None

    # ------------------------------------------------------------------
    # Session creation
    # ------------------------------------------------------------------

    async def create_session(
        self,
        host: str,
        protocol: TransportProtocol,
        credential: Credential,
        *,
        port: int | None = None,
        config_overrides: dict[str, Any] | None = None,
        credential_id: int | None = None,
        tags: list[str] | None = None,
        auto_refresh: bool = True,
    ) -> Session:
        """Create a new session to *host* over *protocol*.

        Parameters
        ----------
        host:
            Target hostname or IP.
        protocol:
            Transport protocol to use.
        credential:
            Authentication material.
        port:
            Override the default port for *protocol*.
        config_overrides:
            Extra key-value pairs merged into :class:`TransportConfig`.
        credential_id:
            Optional foreign key into the credential store.
        tags:
            Initial tags for the session.
        auto_refresh:
            If ``True``, automatically enumerate user context, integrity
            level, privileges, and OS info after connecting.

        Returns
        -------
        Session
            A fully initialised, active session.
        """
        config = TransportConfig(host=host, port=port)
        if config_overrides:
            for k, v in config_overrides.items():
                if hasattr(config, k):
                    object.__setattr__(config, k, v)
                else:
                    config.extra[k] = v

        transport = await self._pool.acquire(protocol, config, credential)

        async with self._lock:
            session_id = self._next_id
            self._next_id += 1

        session = Session(
            id=session_id,
            host=host,
            transport=transport,
            transport_protocol=protocol,
            credential_id=credential_id,
            status=SessionStatus.ACTIVE,
            tags=list(tags or []),
            _job_manager=self._job_manager,
        )

        if auto_refresh:
            try:
                await session.refresh_info()
            except Exception as exc:
                logger.warning(
                    "Auto-refresh for session #%d failed: %s.  "
                    "Session is open but metadata may be incomplete.",
                    session_id,
                    exc,
                )

        async with self._lock:
            self._sessions[session_id] = session

        logger.info("Session #%d created: %s", session_id, session)
        return session

    async def create_session_auto(
        self,
        host: str,
        credential: Credential,
        *,
        preferred_protocols: list[TransportProtocol] | None = None,
        **kwargs: Any,
    ) -> Session:
        """Auto-detect the best available protocol and create a session.

        The method probes the target for open transport ports, picks the
        first that succeeds, and delegates to :meth:`create_session`.
        """
        available = await detect_protocols(host, protocols=preferred_protocols)
        if not available:
            raise RuntimeError(
                f"No supported transport protocol reachable on {host}."
            )

        # Try each detected protocol until one succeeds.
        last_exc: Exception | None = None
        for proto in available:
            try:
                return await self.create_session(
                    host=host,
                    protocol=proto,
                    credential=credential,
                    **kwargs,
                )
            except Exception as exc:
                logger.debug(
                    "Auto-detect: %s failed for %s: %s",
                    proto.value,
                    host,
                    exc,
                )
                last_exc = exc

        raise RuntimeError(
            f"All detected protocols failed for {host}.  Last error: {last_exc}"
        )

    # ------------------------------------------------------------------
    # Session lookup
    # ------------------------------------------------------------------

    def get(self, session_id: int) -> Session | None:
        """Return the session with *session_id*, or ``None``."""
        return self._sessions.get(session_id)

    def get_or_raise(self, session_id: int) -> Session:
        """Return the session with *session_id*, or raise :class:`KeyError`."""
        session = self._sessions.get(session_id)
        if session is None:
            raise KeyError(f"No session with id {session_id}")
        return session

    def list_sessions(
        self,
        *,
        host: str | None = None,
        status: SessionStatus | None = None,
        protocol: TransportProtocol | None = None,
        tag: str | None = None,
    ) -> list[Session]:
        """Return sessions matching the given filters (all optional)."""
        result: list[Session] = []
        for session in self._sessions.values():
            if host is not None and session.host != host:
                continue
            if status is not None and session.status != status:
                continue
            if protocol is not None and session.transport_protocol != protocol:
                continue
            if tag is not None and tag not in session.tags:
                continue
            result.append(session)
        return result

    @property
    def active_sessions(self) -> list[Session]:
        """Shorthand: return all ACTIVE sessions."""
        return self.list_sessions(status=SessionStatus.ACTIVE)

    @property
    def count(self) -> int:
        """Total number of tracked sessions (all states)."""
        return len(self._sessions)

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------

    async def close_session(self, session_id: int) -> None:
        """Close a session by ID."""
        session = self.get_or_raise(session_id)
        await session.close()

        # Release the transport back to the pool (it may already be closed).
        if session.transport is not None:
            with contextlib.suppress(Exception):
                await self._pool.release(session.transport)

        logger.info("Session #%d closed via manager.", session_id)

    async def close_all(self) -> int:
        """Close every tracked session.  Returns the count of sessions closed."""
        ids = list(self._sessions.keys())
        for sid in ids:
            try:
                await self.close_session(sid)
            except Exception as exc:
                logger.warning("Error closing session #%d: %s", sid, exc)
        return len(ids)

    async def remove_session(self, session_id: int) -> None:
        """Close and remove a session from the registry entirely."""
        await self.close_session(session_id)
        self._sessions.pop(session_id, None)

    # ------------------------------------------------------------------
    # Multi-protocol routing
    # ------------------------------------------------------------------

    async def execute_via(
        self,
        session_id: int,
        command: str,
        via: TransportProtocol,
        *,
        timeout: int = 30,
    ) -> CommandResult:
        """Execute *command* on session *session_id* using an alternate protocol.

        A temporary transport is acquired from the pool for the session's
        host and the session's original credential.  This is useful for
        OPSEC reasons (e.g. running a noisy command over WMI while the
        session was opened via WinRM).

        The alternate transport is released back to the pool after use.
        """

        session = self.get_or_raise(session_id)
        if session.status in {SessionStatus.DEAD, SessionStatus.CLOSED}:
            raise RuntimeError(f"Session #{session_id} is not active.")

        # We need the original credential to authenticate the alternate transport.
        # The session does not store the full credential, but the transport does
        # (internally).  We access it via the transport's private attribute.
        cred = getattr(session.transport, "_credential", None)
        if cred is None:
            raise RuntimeError(
                "Cannot route through alternate protocol: session transport "
                "does not expose a credential."
            )

        config = TransportConfig(host=session.host)
        alt_transport = await self._pool.acquire(via, config, cred)

        try:
            result = await alt_transport.execute(command, timeout=timeout)
            session.last_active = datetime.now(UTC)
            return result
        finally:
            await self._pool.release(alt_transport)

    # ------------------------------------------------------------------
    # Tagging
    # ------------------------------------------------------------------

    def add_tag(self, session_id: int, tag: str) -> None:
        """Add *tag* to session *session_id*."""
        session = self.get_or_raise(session_id)
        if tag not in session.tags:
            session.tags.append(tag)

    def remove_tag(self, session_id: int, tag: str) -> None:
        """Remove *tag* from session *session_id* (no-op if absent)."""
        session = self.get_or_raise(session_id)
        with contextlib.suppress(ValueError):
            session.tags.remove(tag)

    def sessions_by_tag(self, tag: str) -> list[Session]:
        """Return all sessions tagged with *tag*."""
        return self.list_sessions(tag=tag)

    # ------------------------------------------------------------------
    # Session upgrade
    # ------------------------------------------------------------------

    async def upgrade_session(
        self,
        session_id: int,
        new_integrity: str,
    ) -> Session:
        """Record an integrity-level upgrade for session *session_id*.

        Call this after a successful privilege escalation module has
        elevated the session's security context.
        """
        session = self.get_or_raise(session_id)
        await session.upgrade_integrity(new_integrity)
        return session

    # ------------------------------------------------------------------
    # Job management (delegated)
    # ------------------------------------------------------------------

    @property
    def job_manager(self) -> JobManager:
        """Return the shared :class:`JobManager`."""
        return self._job_manager

    async def create_job(
        self,
        session_id: int,
        name: str,
        coro: Any,
        *,
        module_name: str | None = None,
    ) -> Job:
        """Create a background job bound to session *session_id*."""
        session = self.get_or_raise(session_id)
        return await session.run_background(name, coro, module_name=module_name)

    def list_jobs(
        self,
        session_id: int | None = None,
        status: JobStatus | None = None,
    ) -> list[Job]:
        """List jobs, optionally filtered by session and status."""
        return self._job_manager.list_jobs(session_id=session_id, status=status)

    # ------------------------------------------------------------------
    # Health-check loop
    # ------------------------------------------------------------------

    def start_health_checks(self) -> None:
        """Start the periodic background health-check loop.

        Call this once during framework initialization.  Safe to call
        multiple times (subsequent calls are no-ops).
        """
        if self._health_task is not None and not self._health_task.done():
            return

        self._health_task = asyncio.create_task(
            self._health_loop(),
            name="session-health-check",
        )
        logger.info(
            "Session health-check loop started (interval=%.0fs).",
            self._health_check_interval,
        )

    def stop_health_checks(self) -> None:
        """Stop the background health-check loop."""
        if self._health_task is not None:
            self._health_task.cancel()
            self._health_task = None

    async def run_health_check(self) -> dict[str, int]:
        """Run a single health check across all non-closed sessions.

        Returns a summary dict with keys ``alive``, ``dead``, ``closed``.
        """
        alive = 0
        dead = 0
        closed = 0

        for session in list(self._sessions.values()):
            if session.status == SessionStatus.CLOSED:
                closed += 1
                continue

            is_alive = await session.check_alive()
            if is_alive:
                alive += 1
            else:
                dead += 1
                if self._auto_close_dead:
                    try:
                        await self.close_session(session.id)
                        closed += 1
                        dead -= 1
                    except Exception as exc:
                        logger.warning(
                            "Auto-close of dead session #%d failed: %s",
                            session.id,
                            exc,
                        )

        return {"alive": alive, "dead": dead, "closed": closed}

    async def _health_loop(self) -> None:
        """Internal loop that runs health checks periodically."""
        try:
            while True:
                await asyncio.sleep(self._health_check_interval)
                try:
                    summary = await self.run_health_check()
                    logger.debug("Health check: %s", summary)
                except Exception as exc:
                    logger.error("Health check failed: %s", exc)
        except asyncio.CancelledError:
            logger.info("Session health-check loop stopped.")

    # ------------------------------------------------------------------
    # Shutdown
    # ------------------------------------------------------------------

    async def shutdown(self) -> None:
        """Gracefully shut down the session manager.

        Stops health checks, cancels all jobs, closes all sessions, and
        drains the transport pool.
        """
        self.stop_health_checks()
        await self._job_manager.shutdown()
        await self.close_all()
        await self._pool.close_all()
        logger.info("SessionManager shut down.")

    # ------------------------------------------------------------------
    # Dunder
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<SessionManager sessions={self.count} "
            f"active={len(self.active_sessions)}>"
        )
