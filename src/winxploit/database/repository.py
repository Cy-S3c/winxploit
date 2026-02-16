"""
winxploit.database.repository - Repository Pattern for Data Access
===================================================================

Implements the **repository pattern** on top of async SQLAlchemy sessions.
Every entity family has its own repository class that inherits from
:class:`BaseRepository` (generic CRUD) and adds domain-specific queries.

Typical usage::

    async with db.session() as sess:
        host_repo = HostRepository(sess)
        host = await host_repo.find_by_ip("10.0.0.1")
        if host is None:
            host = await host_repo.create(ip="10.0.0.1", os="Windows 11")
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Generic, TypeVar

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from winxploit.database.models import (
    ArtifactRecord,
    AttackPath,
    Base,
    Credential,
    EventLog,
    Finding,
    Host,
    Loot,
    ModuleRun,
    Service,
)
from winxploit.database.models import (
    Session as SessionModel,
)

logger = logging.getLogger("winxploit.database.repository")

ModelT = TypeVar("ModelT", bound=Base)


# ---------------------------------------------------------------------------
# BaseRepository
# ---------------------------------------------------------------------------


class BaseRepository(Generic[ModelT]):
    """Generic async CRUD repository for a single ORM model.

    Subclass this and set :attr:`model` to the target ORM class.

    Args:
        session: An active :class:`AsyncSession`.
    """

    model: type[ModelT]  # Must be overridden in subclasses

    def __init__(self, session: AsyncSession) -> None:
        self._session: AsyncSession = session

    async def get_by_id(self, entity_id: int) -> ModelT | None:
        """Fetch a single record by primary key.

        Returns:
            The model instance, or ``None`` if not found.
        """
        return await self._session.get(self.model, entity_id)

    async def get_all(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
    ) -> Sequence[ModelT]:
        """Return all records with optional pagination.

        Args:
            offset: Number of rows to skip.
            limit:  Maximum number of rows to return.
        """
        stmt = select(self.model).offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def count(self) -> int:
        """Return the total number of records."""
        stmt = select(func.count()).select_from(self.model)
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def create(self, **kwargs: Any) -> ModelT:
        """Insert a new record and return the model instance.

        Args:
            **kwargs: Column values for the new record.
        """
        instance = self.model(**kwargs)
        self._session.add(instance)
        await self._session.flush()
        await self._session.refresh(instance)
        return instance

    async def update_by_id(self, entity_id: int, **kwargs: Any) -> ModelT | None:
        """Update a record by primary key.

        Returns:
            The updated instance, or ``None`` if the ID was not found.
        """
        instance = await self.get_by_id(entity_id)
        if instance is None:
            return None
        for key, value in kwargs.items():
            setattr(instance, key, value)
        await self._session.flush()
        await self._session.refresh(instance)
        return instance

    async def delete_by_id(self, entity_id: int) -> bool:
        """Delete a record by primary key.

        Returns:
            ``True`` if a row was deleted, ``False`` if the ID was not found.
        """
        instance = await self.get_by_id(entity_id)
        if instance is None:
            return False
        await self._session.delete(instance)
        await self._session.flush()
        return True

    async def bulk_create(self, records: list[dict[str, Any]]) -> list[ModelT]:
        """Insert multiple records at once.

        Args:
            records: A list of dicts, each a set of column values.

        Returns:
            The list of newly created model instances.
        """
        instances = [self.model(**rec) for rec in records]
        self._session.add_all(instances)
        await self._session.flush()
        for inst in instances:
            await self._session.refresh(inst)
        return instances

    async def exists(self, entity_id: int) -> bool:
        """Check whether a record with the given ID exists."""
        return (await self.get_by_id(entity_id)) is not None


# ---------------------------------------------------------------------------
# HostRepository
# ---------------------------------------------------------------------------


class HostRepository(BaseRepository[Host]):
    """Data access for :class:`Host` records."""

    model = Host

    async def find_by_ip(self, ip: str) -> Host | None:
        """Find a host by IP address."""
        stmt = select(Host).where(Host.ip == ip)
        result = await self._session.execute(stmt)
        return result.scalars().first()

    async def find_by_hostname(self, hostname: str) -> Host | None:
        """Find a host by hostname (case-insensitive)."""
        stmt = select(Host).where(func.lower(Host.hostname) == hostname.lower())
        result = await self._session.execute(stmt)
        return result.scalars().first()

    async def find_by_domain(self, domain: str) -> Sequence[Host]:
        """Return all hosts belonging to *domain*."""
        stmt = select(Host).where(func.lower(Host.domain) == domain.lower())
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def search(self, query: str) -> Sequence[Host]:
        """Free-text search across IP, hostname, OS, domain, and notes."""
        pattern = f"%{query}%"
        stmt = select(Host).where(
            or_(
                Host.ip.ilike(pattern),
                Host.hostname.ilike(pattern),
                Host.os.ilike(pattern),
                Host.domain.ilike(pattern),
                Host.notes.ilike(pattern),
            )
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def get_or_create(self, ip: str, **kwargs: Any) -> tuple[Host, bool]:
        """Return the existing host for *ip*, or create one.

        Returns:
            A tuple of (host, created) where *created* is ``True`` if a new
            record was inserted.
        """
        existing = await self.find_by_ip(ip)
        if existing is not None:
            return existing, False
        host = await self.create(ip=ip, **kwargs)
        return host, True

    async def touch(self, host_id: int) -> None:
        """Update ``last_seen`` to the current UTC time."""
        stmt = (
            update(Host)
            .where(Host.id == host_id)
            .values(last_seen=datetime.now(UTC))
        )
        await self._session.execute(stmt)
        await self._session.flush()

    async def find_domain_controllers(self) -> Sequence[Host]:
        """Return all hosts flagged as domain controllers."""
        stmt = select(Host).where(Host.is_domain_controller.is_(True))
        result = await self._session.execute(stmt)
        return result.scalars().all()


# ---------------------------------------------------------------------------
# ServiceRepository
# ---------------------------------------------------------------------------


class ServiceRepository(BaseRepository[Service]):
    """Data access for :class:`Service` records."""

    model = Service

    async def find_by_host(self, host_id: int) -> Sequence[Service]:
        """Return all services on a given host."""
        stmt = select(Service).where(Service.host_id == host_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_port(self, port: int, protocol: str = "tcp") -> Sequence[Service]:
        """Return all services listening on a specific port/protocol."""
        stmt = select(Service).where(
            and_(Service.port == port, Service.protocol == protocol)
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_name(self, name: str) -> Sequence[Service]:
        """Return services matching a service name (case-insensitive)."""
        stmt = select(Service).where(func.lower(Service.name) == name.lower())
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def get_or_create(
        self, host_id: int, port: int, protocol: str = "tcp", **kwargs: Any
    ) -> tuple[Service, bool]:
        """Return the existing service or create a new one.

        Returns:
            (service, created) tuple.
        """
        stmt = select(Service).where(
            and_(
                Service.host_id == host_id,
                Service.port == port,
                Service.protocol == protocol,
            )
        )
        result = await self._session.execute(stmt)
        existing = result.scalars().first()
        if existing is not None:
            return existing, False
        svc = await self.create(host_id=host_id, port=port, protocol=protocol, **kwargs)
        return svc, True


# ---------------------------------------------------------------------------
# CredentialRepository
# ---------------------------------------------------------------------------


class CredentialRepository(BaseRepository[Credential]):
    """Data access for :class:`Credential` records."""

    model = Credential

    async def find_by_type(self, cred_type: str) -> Sequence[Credential]:
        """Return all credentials of a given type (e.g. 'ntlm_hash')."""
        stmt = select(Credential).where(
            func.lower(Credential.cred_type) == cred_type.lower()
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_for_host(self, host_id: int) -> Sequence[Credential]:
        """Return credentials sourced from a particular host."""
        stmt = select(Credential).where(Credential.source_host_id == host_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_username(self, username: str, domain: str | None = None) -> Sequence[Credential]:
        """Find credentials by username, optionally scoped to a domain."""
        conditions = [func.lower(Credential.username) == username.lower()]
        if domain is not None:
            conditions.append(func.lower(Credential.domain) == domain.lower())
        stmt = select(Credential).where(and_(*conditions))
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_admin_creds(self) -> Sequence[Credential]:
        """Return credentials that have admin-on-hosts entries."""
        stmt = select(Credential).where(
            Credential.admin_on_hosts.isnot(None)
        )
        result = await self._session.execute(stmt)
        # Filter in Python because JSON column querying varies by backend.
        return [c for c in result.scalars().all() if c.admin_on_hosts]

    async def find_verified(self) -> Sequence[Credential]:
        """Return only verified credentials."""
        stmt = select(Credential).where(Credential.verified.is_(True))
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def dedup(self) -> int:
        """Remove duplicate credentials (same type + domain + username + value).

        Keeps the earliest record (smallest ID).

        Returns:
            Number of duplicates removed.
        """
        stmt = select(Credential).order_by(Credential.id)
        result = await self._session.execute(stmt)
        all_creds = list(result.scalars().all())

        seen: set[tuple[str, str | None, str, str]] = set()
        to_delete: list[int] = []
        for cred in all_creds:
            key = (cred.cred_type.lower(), (cred.domain or "").lower(), cred.username.lower(), cred.value)
            if key in seen:
                to_delete.append(cred.id)
            else:
                seen.add(key)

        if to_delete:
            stmt_del = delete(Credential).where(Credential.id.in_(to_delete))
            await self._session.execute(stmt_del)
            await self._session.flush()
            logger.info("Deduplication removed %d credential(s)", len(to_delete))

        return len(to_delete)

    async def add_credential(
        self,
        cred_type: str,
        username: str,
        value: str,
        *,
        domain: str | None = None,
        source_module: str | None = None,
        source_session_id: int | None = None,
        source_host_id: int | None = None,
    ) -> tuple[Credential, bool]:
        """Insert a credential if it does not already exist (by type+domain+user+value).

        Returns:
            (credential, created) tuple.
        """
        key_conditions = [
            func.lower(Credential.cred_type) == cred_type.lower(),
            func.lower(Credential.username) == username.lower(),
            Credential.value == value,
        ]
        if domain:
            key_conditions.append(func.lower(Credential.domain) == domain.lower())
        else:
            key_conditions.append(
                or_(Credential.domain.is_(None), Credential.domain == "")
            )

        stmt = select(Credential).where(and_(*key_conditions))
        result = await self._session.execute(stmt)
        existing = result.scalars().first()
        if existing is not None:
            return existing, False

        cred = await self.create(
            cred_type=cred_type,
            username=username,
            value=value,
            domain=domain,
            source_module=source_module,
            source_session_id=source_session_id,
            source_host_id=source_host_id,
        )
        return cred, True


# ---------------------------------------------------------------------------
# SessionRepository
# ---------------------------------------------------------------------------


class SessionRepository(BaseRepository[SessionModel]):
    """Data access for :class:`Session` records."""

    model = SessionModel

    async def find_active(self) -> Sequence[SessionModel]:
        """Return all sessions with status ``'active'``."""
        stmt = select(SessionModel).where(SessionModel.status == "active")
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_host(self, host_id: int) -> Sequence[SessionModel]:
        """Return all sessions for a host, newest first."""
        stmt = (
            select(SessionModel)
            .where(SessionModel.host_id == host_id)
            .order_by(SessionModel.created_at.desc())
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_transport(self, transport: str) -> Sequence[SessionModel]:
        """Return sessions using a particular transport protocol."""
        stmt = select(SessionModel).where(
            func.lower(SessionModel.transport) == transport.lower()
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def close_session(
        self, session_id: int, *, reason: str = "manual"
    ) -> SessionModel | None:
        """Mark a session as closed.

        Returns:
            The updated session, or ``None`` if not found.
        """
        return await self.update_by_id(
            session_id,
            status="closed",
            closed_at=datetime.now(UTC),
            close_reason=reason,
        )

    async def close_all(self, *, reason: str = "shutdown") -> int:
        """Close every active session.

        Returns:
            Number of sessions closed.
        """
        now = datetime.now(UTC)
        stmt = (
            update(SessionModel)
            .where(SessionModel.status == "active")
            .values(status="closed", closed_at=now, close_reason=reason)
        )
        result = await self._session.execute(stmt)
        await self._session.flush()
        return result.rowcount  # type: ignore[return-value]

    async def find_elevated(self) -> Sequence[SessionModel]:
        """Return active sessions with High or System integrity."""
        stmt = select(SessionModel).where(
            and_(
                SessionModel.status == "active",
                or_(
                    func.lower(SessionModel.integrity_level) == "high",
                    func.lower(SessionModel.integrity_level) == "system",
                ),
            )
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()


# ---------------------------------------------------------------------------
# EventRepository
# ---------------------------------------------------------------------------


class EventRepository(BaseRepository[EventLog]):
    """Data access for :class:`EventLog` records."""

    model = EventLog

    async def add_event(
        self,
        action: str,
        *,
        operator: str | None = None,
        session_id: int | None = None,
        module_name: str | None = None,
        data: dict[str, Any] | None = None,
        severity: str = "info",
    ) -> EventLog:
        """Convenience method to insert a new event."""
        return await self.create(
            action=action,
            operator=operator,
            session_id=session_id,
            module_name=module_name,
            data=data,
            severity=severity,
        )

    async def search(
        self,
        *,
        action: str | None = None,
        severity: str | None = None,
        module_name: str | None = None,
        session_id: int | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int | None = 100,
    ) -> Sequence[EventLog]:
        """Query events by one or more filters (AND logic)."""
        stmt = select(EventLog)
        if action is not None:
            stmt = stmt.where(EventLog.action == action)
        if severity is not None:
            stmt = stmt.where(EventLog.severity == severity)
        if module_name is not None:
            stmt = stmt.where(EventLog.module_name == module_name)
        if session_id is not None:
            stmt = stmt.where(EventLog.session_id == session_id)
        if since is not None:
            stmt = stmt.where(EventLog.timestamp >= since)
        if until is not None:
            stmt = stmt.where(EventLog.timestamp <= until)
        stmt = stmt.order_by(EventLog.timestamp.desc())
        if limit is not None:
            stmt = stmt.limit(limit)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def get_timeline(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 500,
    ) -> Sequence[EventLog]:
        """Return an ordered timeline of events (oldest first).

        Args:
            since: Start of the time window (inclusive).
            until: End of the time window (inclusive).
            limit: Maximum events to return.
        """
        stmt = select(EventLog)
        if since is not None:
            stmt = stmt.where(EventLog.timestamp >= since)
        if until is not None:
            stmt = stmt.where(EventLog.timestamp <= until)
        stmt = stmt.order_by(EventLog.timestamp.asc()).limit(limit)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def count_by_severity(self) -> dict[str, int]:
        """Return event counts grouped by severity level."""
        stmt = (
            select(EventLog.severity, func.count())
            .group_by(EventLog.severity)
        )
        result = await self._session.execute(stmt)
        return {row[0]: row[1] for row in result.all()}


# ---------------------------------------------------------------------------
# LootRepository
# ---------------------------------------------------------------------------


class LootRepository(BaseRepository[Loot]):
    """Data access for :class:`Loot` records."""

    model = Loot

    async def find_by_host(self, host_id: int) -> Sequence[Loot]:
        """Return loot items collected from a specific host."""
        stmt = select(Loot).where(Loot.host_id == host_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_type(self, loot_type: str) -> Sequence[Loot]:
        """Return loot items of a given type (e.g. ``'file'``, ``'hash'``)."""
        stmt = select(Loot).where(func.lower(Loot.loot_type) == loot_type.lower())
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_session(self, session_id: int) -> Sequence[Loot]:
        """Return loot items collected during a specific session."""
        stmt = select(Loot).where(Loot.session_id == session_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_module(self, module_name: str) -> Sequence[Loot]:
        """Return loot items produced by a specific module."""
        stmt = select(Loot).where(Loot.module_name == module_name)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def search(self, query: str) -> Sequence[Loot]:
        """Free-text search across loot description and path."""
        pattern = f"%{query}%"
        stmt = select(Loot).where(
            or_(
                Loot.description.ilike(pattern),
                Loot.path.ilike(pattern),
            )
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()


# ---------------------------------------------------------------------------
# ModuleRunRepository
# ---------------------------------------------------------------------------


class ModuleRunRepository(BaseRepository[ModuleRun]):
    """Data access for :class:`ModuleRun` records."""

    model = ModuleRun

    async def find_by_module(self, module_name: str) -> Sequence[ModuleRun]:
        """Return all runs of a specific module."""
        stmt = (
            select(ModuleRun)
            .where(ModuleRun.module_name == module_name)
            .order_by(ModuleRun.started_at.desc())
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_host(self, host_id: int) -> Sequence[ModuleRun]:
        """Return all module runs against a specific host."""
        stmt = (
            select(ModuleRun)
            .where(ModuleRun.host_id == host_id)
            .order_by(ModuleRun.started_at.desc())
        )
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_successful(self) -> Sequence[ModuleRun]:
        """Return all successful module runs."""
        stmt = select(ModuleRun).where(ModuleRun.success.is_(True))
        result = await self._session.execute(stmt)
        return result.scalars().all()


# ---------------------------------------------------------------------------
# FindingRepository
# ---------------------------------------------------------------------------


class FindingRepository(BaseRepository[Finding]):
    """Data access for :class:`Finding` records."""

    model = Finding

    async def find_by_host(self, host_id: int) -> Sequence[Finding]:
        """Return findings for a specific host."""
        stmt = select(Finding).where(Finding.host_id == host_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_severity(self, severity: str) -> Sequence[Finding]:
        """Return findings filtered by severity level."""
        stmt = select(Finding).where(func.lower(Finding.severity) == severity.lower())
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def count_by_severity(self) -> dict[str, int]:
        """Return finding counts grouped by severity."""
        stmt = select(Finding.severity, func.count()).group_by(Finding.severity)
        result = await self._session.execute(stmt)
        return {row[0]: row[1] for row in result.all()}


# ---------------------------------------------------------------------------
# ArtifactRepository
# ---------------------------------------------------------------------------


class ArtifactRepository(BaseRepository[ArtifactRecord]):
    """Data access for :class:`ArtifactRecord` records."""

    model = ArtifactRecord

    async def find_pending_cleanup(self) -> Sequence[ArtifactRecord]:
        """Return artifacts that still need to be cleaned up."""
        stmt = select(ArtifactRecord).where(ArtifactRecord.cleanup_status == "pending")
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_session(self, session_id: int) -> Sequence[ArtifactRecord]:
        """Return artifacts created during a specific session."""
        stmt = select(ArtifactRecord).where(ArtifactRecord.session_id == session_id)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def mark_cleaned(self, artifact_id: int) -> ArtifactRecord | None:
        """Set an artifact's cleanup_status to 'cleaned'."""
        return await self.update_by_id(artifact_id, cleanup_status="cleaned")

    async def mark_failed(self, artifact_id: int) -> ArtifactRecord | None:
        """Set an artifact's cleanup_status to 'failed'."""
        return await self.update_by_id(artifact_id, cleanup_status="failed")


# ---------------------------------------------------------------------------
# AttackPathRepository
# ---------------------------------------------------------------------------


class AttackPathRepository(BaseRepository[AttackPath]):
    """Data access for :class:`AttackPath` records."""

    model = AttackPath

    async def find_from(self, source_state: str) -> Sequence[AttackPath]:
        """Return all paths originating from a given state."""
        stmt = select(AttackPath).where(AttackPath.source_state == source_state)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_to(self, target_state: str) -> Sequence[AttackPath]:
        """Return all paths leading to a given target state."""
        stmt = select(AttackPath).where(AttackPath.target_state == target_state)
        result = await self._session.execute(stmt)
        return result.scalars().all()

    async def find_by_technique(self, technique: str) -> Sequence[AttackPath]:
        """Return paths using a specific technique."""
        stmt = select(AttackPath).where(AttackPath.technique == technique)
        result = await self._session.execute(stmt)
        return result.scalars().all()
