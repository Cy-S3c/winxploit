"""
winxploit.core.state_recorder - Engagement state persistence
=============================================================

:class:`EngagementRecorder` subscribes to the :class:`EventBus` and mirrors
every meaningful framework event into the SQLAlchemy database, making
harvested credentials, sessions, artifacts, and module runs **durable**.

It maintains lightweight runtime-id → database-id maps so that later
events (e.g. ``credential.verified``) can look up the DB row created by an
earlier event (``credential.found``) without performing redundant SELECTs.

Every handler swallows its own exceptions so a DB failure can **never**
propagate into :meth:`EventBus.publish` and abort module execution.

Usage::

    recorder = EngagementRecorder(db, event_bus)
    recorder.install()   # subscribe all handlers

    # … framework runs …

    recorder.uninstall() # remove subscriptions on shutdown

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from typing import Any

from winxploit.core.event_bus import Event, EventBus
from winxploit.database.engine import DatabaseEngine
from winxploit.database.repository import (
    ArtifactRepository,
    CredentialRepository,
    EventRepository,
    HostRepository,
    ModuleRunRepository,
    SessionRepository,
)

logger = logging.getLogger(__name__)


class EngagementRecorder:
    """Subscribes to the EventBus and persists engagement state to the DB.

    Parameters
    ----------
    db:
        The :class:`~winxploit.database.engine.DatabaseEngine` to write to.
    event_bus:
        The :class:`~winxploit.core.event_bus.EventBus` to subscribe to.
    """

    def __init__(self, db: DatabaseEngine | None, event_bus: EventBus) -> None:
        self._db = db
        self._bus = event_bus

        # runtime-id -> db-id maps (in-memory, session lifetime)
        self._host_ids: dict[str, int] = {}        # ip -> hosts.id
        self._cred_db_ids: dict[int, int] = {}     # runtime cred id -> credentials.id
        self._session_db_ids: dict[int, int] = {}  # runtime session id -> sessions.id

        self._sub_ids: list[str] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def install(self) -> None:
        """Subscribe all event handlers to the bus."""
        handlers = [
            ("credential.found",    self._on_credential_found),
            ("credential.verified", self._on_credential_verified),
            ("session.opened",      self._on_session_opened),
            ("session.closed",      self._on_session_closed),
            ("artifact.created",    self._on_artifact_created),
            ("module.run",          self._on_module_run),
            ("*",                   self._on_any_event),
        ]
        for pattern, handler in handlers:
            sub_id = self._bus.subscribe(pattern, handler)
            self._sub_ids.append(sub_id)
        logger.debug("EngagementRecorder: installed %d subscriptions", len(self._sub_ids))

    def uninstall(self) -> None:
        """Remove all subscriptions installed by this recorder."""
        for sub_id in self._sub_ids:
            self._bus.unsubscribe(sub_id)
        self._sub_ids.clear()
        logger.debug("EngagementRecorder: uninstalled all subscriptions")

    # Alias so callers can call close() as well
    close = uninstall

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _resolve_host(self, sess: Any, ip: str | None) -> int | None:
        """Return the DB host.id for *ip*, creating the row if needed.

        Uses an in-process cache to avoid repeated SELECTs in the same
        engagement session.  Must be called from within an active
        ``scoped_session`` context (the same ``sess``).
        """
        if not ip:
            return None
        if ip in self._host_ids:
            return self._host_ids[ip]
        host, _ = await HostRepository(sess).get_or_create(ip)
        self._host_ids[ip] = host.id
        return host.id

    def _db_session_id(self, runtime_id: int | None) -> int | None:
        """Map a runtime session id to its DB counterpart (or None)."""
        if runtime_id is None:
            return None
        return self._session_db_ids.get(runtime_id)

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    async def _on_credential_found(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            async for s in self._db.scoped_session():
                host_id = await self._resolve_host(s, d.get("source_host"))
                row, _created = await CredentialRepository(s).add_credential(
                    cred_type=d.get("type", "plaintext"),
                    username=d.get("username", ""),
                    value=d.get("value", ""),
                    domain=d.get("domain") or None,
                    source_module=d.get("source_module"),
                    source_session_id=None,
                    source_host_id=host_id,
                )
                # Merge extended fields from the payload — union the lists so a
                # re-published/deduped credential never drops data already on the
                # existing row (mirrors _on_credential_verified's merge semantics).
                if d.get("verified"):
                    row.verified = True
                vp = d.get("verified_protocols")
                if vp:
                    merged_vp = list(row.verified_protocols or [])
                    for proto in vp:
                        if proto not in merged_vp:
                            merged_vp.append(proto)
                    row.verified_protocols = merged_vp
                ao = d.get("admin_on")
                if ao:
                    merged_ao = list(row.admin_on_hosts or [])
                    for host in ao:
                        if host not in merged_ao:
                            merged_ao.append(host)
                    row.admin_on_hosts = merged_ao
                # Preserve existing provenance; only set parent when absent.
                pc = d.get("parent_credential_id")
                if pc is not None and row.parent_credential_id is None:
                    row.parent_credential_id = pc
                # Record runtime -> DB mapping
                runtime_id = d.get("id")
                if runtime_id is not None:
                    self._cred_db_ids[int(runtime_id)] = row.id
        except Exception:
            logger.exception("EngagementRecorder._on_credential_found error (swallowed)")

    async def _on_credential_verified(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            runtime_id = d.get("id")
            if runtime_id is None:
                return
            # Warm-reloaded credentials keep their DB id as the in-memory id but
            # are not in the map (reload bypasses _on_credential_found), so fall
            # back to treating the runtime id as the DB id. Newly-added creds are
            # always mapped, so the fallback only applies to reloaded rows.
            db_id = self._cred_db_ids.get(int(runtime_id), int(runtime_id))
            async for s in self._db.scoped_session():
                row = await CredentialRepository(s).get_by_id(db_id)
                if row is None:
                    return
                row.verified = True
                proto = (d.get("protocol") or "").upper()
                protos: list[str] = list(row.verified_protocols or [])
                if proto and proto not in protos:
                    protos.append(proto)
                row.verified_protocols = protos
                if d.get("admin") and d.get("host"):
                    hosts: list[str] = list(row.admin_on_hosts or [])
                    if d["host"] not in hosts:
                        hosts.append(d["host"])
                    row.admin_on_hosts = hosts
        except Exception:
            logger.exception("EngagementRecorder._on_credential_verified error (swallowed)")

    async def _on_session_opened(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            host_str = d.get("host", "")
            async for s in self._db.scoped_session():
                host_id = await self._resolve_host(s, host_str) if host_str else None
                if host_id is None:
                    logger.warning(
                        "EngagementRecorder: session.opened event has no host; skipping DB write"
                    )
                    return

                # Resolve credential id: prefer cached DB id
                cred_db_id: int | None = None
                runtime_cred_id = d.get("credential_id")
                if runtime_cred_id is not None:
                    cred_db_id = self._cred_db_ids.get(int(runtime_cred_id))

                db_sess = await SessionRepository(s).create(
                    host_id=host_id,
                    transport=d.get("transport", ""),
                    credential_id=cred_db_id,
                    port=d.get("port"),
                    user_context=d.get("user_context"),
                    integrity_level=d.get("integrity_level"),
                    status="active",
                )
                runtime_id = d.get("session_id")
                if runtime_id is not None:
                    self._session_db_ids[int(runtime_id)] = db_sess.id
        except Exception:
            logger.exception("EngagementRecorder._on_session_opened error (swallowed)")

    async def _on_session_closed(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            runtime_id = d.get("session_id")
            if runtime_id is None:
                return
            db_id = self._session_db_ids.get(int(runtime_id))
            if db_id is None:
                return
            async for s in self._db.scoped_session():
                await SessionRepository(s).close_session(
                    db_id, reason=d.get("reason", "manual")
                )
        except Exception:
            logger.exception("EngagementRecorder._on_session_closed error (swallowed)")

    async def _on_artifact_created(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            db_session_id = self._db_session_id(d.get("session_id"))
            async for s in self._db.scoped_session():
                await ArtifactRepository(s).create(
                    session_id=db_session_id,
                    module_name=d.get("module"),
                    artifact_type=d.get("artifact_type", "file"),
                    path=d.get("path", ""),
                    action=d.get("action", "created"),
                    cleanup_command=d.get("cleanup_command"),
                    description=d.get("description", ""),
                )
        except Exception:
            logger.exception("EngagementRecorder._on_artifact_created error (swallowed)")

    async def _on_module_run(self, event: Event) -> None:
        if self._db is None:
            return
        try:
            d = event.data
            db_session_id = self._db_session_id(d.get("session_id"))
            async for s in self._db.scoped_session():
                await ModuleRunRepository(s).create(
                    module_name=d.get("module", ""),
                    session_id=db_session_id,
                    success=d.get("success"),
                    output=d.get("output"),
                    result_data=d,
                )
        except Exception:
            logger.exception("EngagementRecorder._on_module_run error (swallowed)")

    async def _on_any_event(self, event: Event) -> None:
        """Mirror every event into the EventLog table (catch-all audit trail)."""
        if self._db is None:
            return
        try:
            d = event.data
            db_session_id = self._db_session_id(d.get("session_id"))
            async for s in self._db.scoped_session():
                await EventRepository(s).add_event(
                    action=event.name,
                    session_id=db_session_id,
                    module_name=d.get("module"),
                    data=d,
                    severity=d.get("severity", "info"),
                )
        except Exception:
            logger.exception("EngagementRecorder._on_any_event error (swallowed)")

    # ------------------------------------------------------------------
    # Repr
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<EngagementRecorder subs={len(self._sub_ids)} "
            f"hosts={len(self._host_ids)} "
            f"creds={len(self._cred_db_ids)} "
            f"sessions={len(self._session_db_ids)}>"
        )
