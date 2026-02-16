"""
winxploit.database - Persistence Layer
=======================================

SQLAlchemy 2.0-based ORM models, async engine management, and the
repository pattern for all data operations.

Components
----------
* **models** -- Declarative ORM models for hosts, services, sessions,
  credentials, events, loot, findings, attack paths, artifacts, and more.
* **engine** -- Async engine factory, session maker, and schema
  initialisation (SQLite and PostgreSQL).
* **repository** -- Generic and entity-specific repository classes with
  full CRUD and specialised query methods.
"""

from __future__ import annotations

from winxploit.database.engine import DatabaseEngine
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
    Session,
    Workspace,
)
from winxploit.database.repository import (
    CredentialRepository,
    EventRepository,
    HostRepository,
    LootRepository,
    ServiceRepository,
    SessionRepository,
)

__all__: list[str] = [
    "Base",
    "Host",
    "Service",
    "Session",
    "Credential",
    "EventLog",
    "Loot",
    "ModuleRun",
    "Workspace",
    "AttackPath",
    "Finding",
    "ArtifactRecord",
    "DatabaseEngine",
    "HostRepository",
    "ServiceRepository",
    "CredentialRepository",
    "SessionRepository",
    "EventRepository",
    "LootRepository",
]
