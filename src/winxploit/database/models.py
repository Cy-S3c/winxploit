"""
winxploit.database.models - SQLAlchemy ORM Models
==================================================

Defines all persistent entities used by the Winxploit framework.  Models use
the SQLAlchemy 2.0 ``DeclarativeBase`` / ``mapped_column`` style with full
type annotations.

Relationship overview::

    Host  1-->*  Service
    Host  1-->*  Session
    Host  1-->*  Finding
    Host  1-->*  Loot
    Session  *-->1  Credential  (nullable)
    Session  1-->*  EventLog
    Session  1-->*  ModuleRun
    Session  1-->*  Loot
    Session  1-->*  ArtifactRecord
    Credential  *-->1  Host  (source_host)
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
)

# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------


class Base(DeclarativeBase):
    """Declarative base for all Winxploit ORM models."""

    type_annotation_map = {
        dict[str, Any]: JSON,
    }


def _utcnow() -> datetime:
    """Return the current UTC timestamp (timezone-aware)."""
    return datetime.now(UTC)


# ---------------------------------------------------------------------------
# Host
# ---------------------------------------------------------------------------


class Host(Base):
    """A target host discovered or referenced during an engagement."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    os: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_build: Mapped[str | None] = mapped_column(String(64), nullable=True)
    architecture: Mapped[str | None] = mapped_column(String(16), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    is_domain_controller: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), onupdate=_utcnow
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=dict)

    # Relationships
    services: Mapped[list[Service]] = relationship(
        "Service", back_populates="host", cascade="all, delete-orphan", lazy="selectin"
    )
    sessions: Mapped[list[Session]] = relationship(
        "Session", back_populates="host", cascade="all, delete-orphan", lazy="selectin"
    )
    findings: Mapped[list[Finding]] = relationship(
        "Finding", back_populates="host", cascade="all, delete-orphan", lazy="selectin"
    )
    loot_items: Mapped[list[Loot]] = relationship(
        "Loot", back_populates="host", cascade="all, delete-orphan", lazy="selectin"
    )

    __table_args__ = (
        Index("ix_hosts_ip_domain", "ip", "domain"),
    )

    def __repr__(self) -> str:
        return f"<Host id={self.id} ip={self.ip!r} hostname={self.hostname!r}>"


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class Service(Base):
    """A network service running on a :class:`Host`."""

    __tablename__ = "services"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), nullable=False, default="tcp")
    name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    banner: Mapped[str | None] = mapped_column(Text, nullable=True)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    info: Mapped[str | None] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )

    # Relationships
    host: Mapped[Host] = relationship("Host", back_populates="services")

    __table_args__ = (
        Index("ix_services_host_port", "host_id", "port", "protocol", unique=True),
    )

    def __repr__(self) -> str:
        return f"<Service id={self.id} host_id={self.host_id} port={self.port}/{self.protocol}>"


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------


class Session(Base):
    """An interactive session to a target :class:`Host`."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    transport: Mapped[str] = mapped_column(String(32), nullable=False)
    credential_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    user_context: Mapped[str | None] = mapped_column(String(255), nullable=True)
    integrity_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    privileges: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reconnect_hint: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    last_active: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), onupdate=_utcnow
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    close_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Relationships
    host: Mapped[Host] = relationship("Host", back_populates="sessions")
    credential: Mapped[Credential | None] = relationship(
        "Credential", back_populates="sessions", lazy="selectin"
    )
    events: Mapped[list[EventLog]] = relationship(
        "EventLog", back_populates="session", cascade="all, delete-orphan", lazy="selectin"
    )
    module_runs: Mapped[list[ModuleRun]] = relationship(
        "ModuleRun", back_populates="session", cascade="all, delete-orphan", lazy="selectin"
    )
    loot_items: Mapped[list[Loot]] = relationship(
        "Loot", back_populates="session", cascade="all, delete-orphan", lazy="selectin"
    )
    artifacts: Mapped[list[ArtifactRecord]] = relationship(
        "ArtifactRecord", back_populates="session", cascade="all, delete-orphan", lazy="selectin"
    )

    def __repr__(self) -> str:
        return (
            f"<Session id={self.id} host_id={self.host_id} "
            f"transport={self.transport!r} status={self.status!r}>"
        )


# ---------------------------------------------------------------------------
# Credential
# ---------------------------------------------------------------------------


class Credential(Base):
    """A credential (password, hash, ticket, key) obtained during the engagement."""

    __tablename__ = "credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cred_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    source_module: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_session_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_host_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    obtained_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    verified: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    verified_protocols: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=list)
    admin_on_hosts: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=list)
    parent_credential_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=dict)

    # Relationships
    sessions: Mapped[list[Session]] = relationship(
        "Session", back_populates="credential", lazy="selectin"
    )
    source_host: Mapped[Host | None] = relationship(
        "Host", foreign_keys=[source_host_id], lazy="selectin"
    )

    __table_args__ = (
        Index("ix_credentials_domain_user", "domain", "username"),
        Index("ix_credentials_type_user", "cred_type", "username"),
    )

    def __repr__(self) -> str:
        return (
            f"<Credential id={self.id} type={self.cred_type!r} "
            f"domain={self.domain!r} user={self.username!r}>"
        )


# ---------------------------------------------------------------------------
# EventLog
# ---------------------------------------------------------------------------


class EventLog(Base):
    """An auditable event recorded during framework operation."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), index=True
    )
    operator: Mapped[str | None] = mapped_column(String(128), nullable=True)
    session_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    module_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")

    # Relationships
    session: Mapped[Session | None] = relationship("Session", back_populates="events")

    __table_args__ = (
        Index("ix_events_timestamp_action", "timestamp", "action"),
    )

    def __repr__(self) -> str:
        return f"<EventLog id={self.id} action={self.action!r} severity={self.severity!r}>"


# ---------------------------------------------------------------------------
# Loot
# ---------------------------------------------------------------------------


class Loot(Base):
    """Captured data (files, configs, secrets) collected from a target."""

    __tablename__ = "loot"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    session_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    module_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    loot_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )

    # Relationships
    host: Mapped[Host | None] = relationship("Host", back_populates="loot_items")
    session: Mapped[Session | None] = relationship("Session", back_populates="loot_items")

    def __repr__(self) -> str:
        return f"<Loot id={self.id} type={self.loot_type!r}>"


# ---------------------------------------------------------------------------
# ModuleRun
# ---------------------------------------------------------------------------


class ModuleRun(Base):
    """Record of a single module execution attempt."""

    __tablename__ = "module_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    module_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    session_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    host_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    success: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # Relationships
    session: Mapped[Session | None] = relationship("Session", back_populates="module_runs")
    host: Mapped[Host | None] = relationship("Host", lazy="selectin")

    __table_args__ = (
        Index("ix_module_runs_module_host", "module_name", "host_id"),
    )

    def __repr__(self) -> str:
        return (
            f"<ModuleRun id={self.id} module={self.module_name!r} "
            f"success={self.success}>"
        )


# ---------------------------------------------------------------------------
# Workspace
# ---------------------------------------------------------------------------


class Workspace(Base):
    """Metadata record for a workspace (mirrors the JSON file on disk)."""

    __tablename__ = "workspaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    target_range: Mapped[str | None] = mapped_column(Text, nullable=True)
    db_path: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<Workspace id={self.id} name={self.name!r}>"


# ---------------------------------------------------------------------------
# AttackPath
# ---------------------------------------------------------------------------


class AttackPath(Base):
    """An edge in the local privilege-escalation graph."""

    __tablename__ = "attack_paths"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_state: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    target_state: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    technique: Mapped[str] = mapped_column(String(255), nullable=False)
    module_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    success_prob: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    opsec_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    speed_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    prerequisites: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_attack_paths_source_target", "source_state", "target_state"),
    )

    @property
    def composite_score(self) -> float:
        """Weighted composite of success probability, OPSEC, and speed."""
        return (
            self.success_prob * 0.5
            + self.opsec_score * 0.3
            + self.speed_score * 0.2
        )

    def __repr__(self) -> str:
        return (
            f"<AttackPath id={self.id} "
            f"{self.source_state!r} -> {self.target_state!r} "
            f"via {self.technique!r}>"
        )


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


class Finding(Base):
    """A security finding / vulnerability discovered on a host."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    mitre_techniques: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=list)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    module_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Relationships
    host: Mapped[Host | None] = relationship("Host", back_populates="findings")

    __table_args__ = (
        Index("ix_findings_severity_host", "severity", "host_id"),
    )

    def __repr__(self) -> str:
        return f"<Finding id={self.id} title={self.title!r} severity={self.severity!r}>"


# ---------------------------------------------------------------------------
# ArtifactRecord
# ---------------------------------------------------------------------------


class ArtifactRecord(Base):
    """Persistent record of a forensic artifact created on a target system."""

    __tablename__ = "artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    module_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    cleanup_command: Mapped[str | None] = mapped_column(Text, nullable=True)
    cleanup_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Relationships
    session: Mapped[Session | None] = relationship("Session", back_populates="artifacts")

    __table_args__ = (
        Index("ix_artifacts_cleanup_status", "cleanup_status"),
    )

    def __repr__(self) -> str:
        return (
            f"<ArtifactRecord id={self.id} type={self.artifact_type!r} "
            f"path={self.path!r} status={self.cleanup_status!r}>"
        )
