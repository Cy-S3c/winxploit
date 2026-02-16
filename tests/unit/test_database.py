"""Unit tests for winxploit.database components.

Tests cover:
- DatabaseEngine.from_sqlite() creation and lifecycle
- ORM model creation (Host, Service, Credential, etc.)
- BaseRepository CRUD operations
- Specialised repository queries (HostRepository, CredentialRepository, etc.)

All tests use in-memory SQLite via pytest-asyncio.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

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
    Session as SessionModel,
    Workspace,
)
from winxploit.database.engine import DatabaseEngine
from winxploit.database.repository import (
    ArtifactRepository,
    BaseRepository,
    CredentialRepository,
    EventRepository,
    HostRepository,
    LootRepository,
    ServiceRepository,
    SessionRepository,
)


# =============================================================================
# Fixtures
# =============================================================================


@pytest_asyncio.fixture
async def db_engine(tmp_path):
    """Create a DatabaseEngine backed by a temporary SQLite file."""
    db_path = tmp_path / "test_db.db"
    engine = DatabaseEngine.from_sqlite(db_path)
    await engine.init()
    yield engine
    await engine.close()


@pytest_asyncio.fixture
async def db_session(db_engine):
    """Create an AsyncSession from the DatabaseEngine."""
    async with db_engine.session() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def host_in_db(db_session):
    """Insert a test host and return it."""
    host = Host(
        ip="10.10.10.5",
        hostname="WEB01",
        os="Windows Server 2019",
        domain="corp.local",
    )
    db_session.add(host)
    await db_session.flush()
    await db_session.refresh(host)
    return host


# =============================================================================
# DatabaseEngine Tests
# =============================================================================


class TestDatabaseEngine:
    """Tests for DatabaseEngine lifecycle and configuration."""

    async def test_from_sqlite(self, tmp_path):
        db_path = tmp_path / "test.db"
        engine = DatabaseEngine.from_sqlite(db_path)
        assert engine is not None
        assert not engine.is_initialised
        await engine.close()

    async def test_init_creates_tables(self, tmp_path):
        db_path = tmp_path / "test.db"
        engine = DatabaseEngine.from_sqlite(db_path)
        await engine.init()
        assert engine.is_initialised
        await engine.close()

    async def test_health_check(self, db_engine):
        healthy = await db_engine.health_check()
        assert healthy is True

    async def test_session_factory(self, db_engine):
        async with db_engine.session() as session:
            assert isinstance(session, AsyncSession)

    async def test_metadata_property(self, db_engine):
        assert db_engine.metadata is Base.metadata

    async def test_repr(self, db_engine):
        r = repr(db_engine)
        assert "DatabaseEngine" in r
        assert "sqlite" in r.lower()

    async def test_from_sqlite_creates_parent_dirs(self, tmp_path):
        db_path = tmp_path / "deep" / "nested" / "test.db"
        engine = DatabaseEngine.from_sqlite(db_path)
        await engine.init()
        assert engine.is_initialised
        await engine.close()

    async def test_init_is_idempotent(self, tmp_path):
        db_path = tmp_path / "test.db"
        engine = DatabaseEngine.from_sqlite(db_path)
        await engine.init()
        await engine.init()  # Should not raise
        assert engine.is_initialised
        await engine.close()


# =============================================================================
# ORM Model Tests
# =============================================================================


class TestORMModels:
    """Tests for ORM model creation and basic attributes."""

    async def test_create_host(self, db_session):
        host = Host(ip="10.10.10.1", hostname="DC01", os="Windows Server 2022")
        db_session.add(host)
        await db_session.flush()
        await db_session.refresh(host)
        assert host.id is not None
        assert host.ip == "10.10.10.1"
        assert host.hostname == "DC01"
        assert host.is_domain_controller is False

    async def test_create_host_with_domain_controller(self, db_session):
        host = Host(
            ip="10.10.10.1", hostname="DC01", domain="corp.local",
            is_domain_controller=True,
        )
        db_session.add(host)
        await db_session.flush()
        await db_session.refresh(host)
        assert host.is_domain_controller is True

    async def test_create_service(self, db_session, host_in_db):
        svc = Service(
            host_id=host_in_db.id, port=445, protocol="tcp",
            name="SMB", state="open",
        )
        db_session.add(svc)
        await db_session.flush()
        await db_session.refresh(svc)
        assert svc.id is not None
        assert svc.port == 445

    async def test_create_credential(self, db_session):
        cred = Credential(
            cred_type="plaintext", domain="CORP", username="admin",
            value="Password123!",
        )
        db_session.add(cred)
        await db_session.flush()
        await db_session.refresh(cred)
        assert cred.id is not None
        assert cred.cred_type == "plaintext"

    async def test_create_session(self, db_session, host_in_db):
        sess = SessionModel(
            host_id=host_in_db.id, transport="smb",
            user_context="CORP\\admin", integrity_level="High",
        )
        db_session.add(sess)
        await db_session.flush()
        await db_session.refresh(sess)
        assert sess.id is not None
        assert sess.status == "active"

    async def test_create_event_log(self, db_session):
        event = EventLog(
            action="module.started", severity="info",
            data={"module": "escalate/potato/godpotato"},
        )
        db_session.add(event)
        await db_session.flush()
        await db_session.refresh(event)
        assert event.id is not None

    async def test_create_loot(self, db_session, host_in_db):
        loot = Loot(
            host_id=host_in_db.id, loot_type="file",
            path="/loot/sam.hive", description="SAM hive dump",
        )
        db_session.add(loot)
        await db_session.flush()
        await db_session.refresh(loot)
        assert loot.id is not None

    async def test_create_module_run(self, db_session, host_in_db):
        run = ModuleRun(
            module_name="recon/services/smb_enum", host_id=host_in_db.id,
            success=True, output="Found 3 shares",
        )
        db_session.add(run)
        await db_session.flush()
        await db_session.refresh(run)
        assert run.id is not None

    async def test_create_workspace(self, db_session):
        ws = Workspace(name="pentest-q1", description="Q1 internal pentest")
        db_session.add(ws)
        await db_session.flush()
        await db_session.refresh(ws)
        assert ws.id is not None
        assert ws.name == "pentest-q1"

    async def test_create_attack_path(self, db_session):
        path = AttackPath(
            source_state="user_shell",
            target_state="system_shell",
            technique="SeImpersonatePrivilege",
            module_name="escalate/potato/godpotato",
            success_prob=0.9,
            opsec_score=0.3,
            speed_score=0.8,
        )
        db_session.add(path)
        await db_session.flush()
        await db_session.refresh(path)
        assert path.id is not None
        assert 0.5 < path.composite_score < 1.0

    async def test_create_finding(self, db_session, host_in_db):
        finding = Finding(
            host_id=host_in_db.id,
            title="SeImpersonatePrivilege enabled on service account",
            severity="high",
            description="The service account has SeImpersonatePrivilege",
            mitre_techniques=["T1134.001"],
        )
        db_session.add(finding)
        await db_session.flush()
        await db_session.refresh(finding)
        assert finding.id is not None
        assert finding.severity == "high"

    async def test_create_artifact_record(self, db_session):
        art = ArtifactRecord(
            artifact_type="file",
            path="C:\\Windows\\Temp\\payload.exe",
            action="uploaded",
            cleanup_command="del C:\\Windows\\Temp\\payload.exe",
            cleanup_status="pending",
        )
        db_session.add(art)
        await db_session.flush()
        await db_session.refresh(art)
        assert art.id is not None

    async def test_host_repr(self, host_in_db):
        r = repr(host_in_db)
        assert "Host" in r
        assert "10.10.10.5" in r

    async def test_host_service_relationship(self, db_session, host_in_db):
        svc = Service(host_id=host_in_db.id, port=445, protocol="tcp", name="SMB")
        db_session.add(svc)
        await db_session.flush()
        await db_session.refresh(host_in_db)
        assert len(host_in_db.services) >= 1


# =============================================================================
# BaseRepository / HostRepository Tests
# =============================================================================


class TestHostRepository:
    """Tests for HostRepository CRUD and query methods."""

    async def test_create_host(self, db_session):
        repo = HostRepository(db_session)
        host = await repo.create(ip="10.10.10.1", hostname="DC01")
        assert host.id is not None
        assert host.ip == "10.10.10.1"

    async def test_get_by_id(self, db_session):
        repo = HostRepository(db_session)
        host = await repo.create(ip="10.10.10.1")
        fetched = await repo.get_by_id(host.id)
        assert fetched is not None
        assert fetched.ip == "10.10.10.1"

    async def test_get_by_id_nonexistent(self, db_session):
        repo = HostRepository(db_session)
        result = await repo.get_by_id(999)
        assert result is None

    async def test_get_all(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1")
        await repo.create(ip="10.10.10.2")
        all_hosts = await repo.get_all()
        assert len(all_hosts) >= 2

    async def test_get_all_with_pagination(self, db_session):
        repo = HostRepository(db_session)
        for i in range(5):
            await repo.create(ip=f"10.10.10.{i + 1}")
        page = await repo.get_all(offset=2, limit=2)
        assert len(page) == 2

    async def test_count(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1")
        await repo.create(ip="10.10.10.2")
        assert await repo.count() >= 2

    async def test_update_by_id(self, db_session):
        repo = HostRepository(db_session)
        host = await repo.create(ip="10.10.10.1")
        updated = await repo.update_by_id(host.id, hostname="UPDATED")
        assert updated.hostname == "UPDATED"

    async def test_update_by_id_nonexistent(self, db_session):
        repo = HostRepository(db_session)
        result = await repo.update_by_id(999, hostname="ghost")
        assert result is None

    async def test_delete_by_id(self, db_session):
        repo = HostRepository(db_session)
        host = await repo.create(ip="10.10.10.1")
        deleted = await repo.delete_by_id(host.id)
        assert deleted is True
        assert await repo.get_by_id(host.id) is None

    async def test_delete_by_id_nonexistent(self, db_session):
        repo = HostRepository(db_session)
        result = await repo.delete_by_id(999)
        assert result is False

    async def test_find_by_ip(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1", hostname="DC01")
        found = await repo.find_by_ip("10.10.10.1")
        assert found is not None
        assert found.hostname == "DC01"

    async def test_find_by_ip_not_found(self, db_session):
        repo = HostRepository(db_session)
        found = await repo.find_by_ip("192.168.1.1")
        assert found is None

    async def test_find_by_hostname(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1", hostname="DC01")
        found = await repo.find_by_hostname("dc01")  # case-insensitive
        assert found is not None

    async def test_find_by_domain(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1", domain="corp.local")
        await repo.create(ip="10.10.10.2", domain="other.local")
        hosts = await repo.find_by_domain("corp.local")
        assert len(hosts) == 1

    async def test_get_or_create_new(self, db_session):
        repo = HostRepository(db_session)
        host, created = await repo.get_or_create("10.10.10.1", hostname="NEW")
        assert created is True
        assert host.hostname == "NEW"

    async def test_get_or_create_existing(self, db_session):
        repo = HostRepository(db_session)
        await repo.create(ip="10.10.10.1", hostname="EXISTING")
        host, created = await repo.get_or_create("10.10.10.1", hostname="DIFFERENT")
        assert created is False
        assert host.hostname == "EXISTING"

    async def test_exists(self, db_session):
        repo = HostRepository(db_session)
        host = await repo.create(ip="10.10.10.1")
        assert await repo.exists(host.id) is True
        assert await repo.exists(999) is False

    async def test_bulk_create(self, db_session):
        repo = HostRepository(db_session)
        records = [
            {"ip": "10.10.10.1", "hostname": "HOST1"},
            {"ip": "10.10.10.2", "hostname": "HOST2"},
            {"ip": "10.10.10.3", "hostname": "HOST3"},
        ]
        hosts = await repo.bulk_create(records)
        assert len(hosts) == 3
        assert all(h.id is not None for h in hosts)


# =============================================================================
# ServiceRepository Tests
# =============================================================================


class TestServiceRepository:
    """Tests for ServiceRepository."""

    async def test_find_by_host(self, db_session, host_in_db):
        repo = ServiceRepository(db_session)
        await repo.create(host_id=host_in_db.id, port=445, protocol="tcp", name="SMB")
        await repo.create(host_id=host_in_db.id, port=135, protocol="tcp", name="RPC")
        services = await repo.find_by_host(host_in_db.id)
        assert len(services) == 2

    async def test_find_by_port(self, db_session, host_in_db):
        repo = ServiceRepository(db_session)
        await repo.create(host_id=host_in_db.id, port=445, protocol="tcp")
        services = await repo.find_by_port(445)
        assert len(services) >= 1

    async def test_get_or_create_service(self, db_session, host_in_db):
        repo = ServiceRepository(db_session)
        svc, created = await repo.get_or_create(host_in_db.id, 445, "tcp", name="SMB")
        assert created is True
        svc2, created2 = await repo.get_or_create(host_in_db.id, 445, "tcp")
        assert created2 is False
        assert svc.id == svc2.id


# =============================================================================
# CredentialRepository Tests
# =============================================================================


class TestCredentialRepository:
    """Tests for CredentialRepository."""

    async def test_add_credential(self, db_session):
        repo = CredentialRepository(db_session)
        cred, created = await repo.add_credential(
            cred_type="plaintext", username="admin", value="pass", domain="CORP"
        )
        assert created is True
        assert cred.id is not None

    async def test_add_credential_dedup(self, db_session):
        repo = CredentialRepository(db_session)
        _, created1 = await repo.add_credential(
            cred_type="plaintext", username="admin", value="pass", domain="CORP"
        )
        _, created2 = await repo.add_credential(
            cred_type="plaintext", username="admin", value="pass", domain="CORP"
        )
        assert created1 is True
        assert created2 is False

    async def test_find_by_type(self, db_session):
        repo = CredentialRepository(db_session)
        await repo.add_credential(cred_type="plaintext", username="u1", value="p1")
        await repo.add_credential(cred_type="ntlm_hash", username="u2", value="hash")
        creds = await repo.find_by_type("plaintext")
        assert len(creds) == 1

    async def test_find_by_username(self, db_session):
        repo = CredentialRepository(db_session)
        await repo.add_credential(cred_type="plaintext", username="admin", value="p")
        creds = await repo.find_by_username("admin")
        assert len(creds) >= 1

    async def test_find_verified(self, db_session):
        repo = CredentialRepository(db_session)
        cred = await repo.create(
            cred_type="plaintext", username="admin", value="p", verified=True
        )
        verified = await repo.find_verified()
        assert len(verified) >= 1


# =============================================================================
# SessionRepository Tests
# =============================================================================


class TestSessionRepository:
    """Tests for SessionRepository."""

    async def test_find_active(self, db_session, host_in_db):
        repo = SessionRepository(db_session)
        await repo.create(
            host_id=host_in_db.id, transport="smb", status="active"
        )
        active = await repo.find_active()
        assert len(active) >= 1

    async def test_close_session(self, db_session, host_in_db):
        repo = SessionRepository(db_session)
        sess = await repo.create(
            host_id=host_in_db.id, transport="smb", status="active"
        )
        closed = await repo.close_session(sess.id, reason="test")
        assert closed.status == "closed"
        assert closed.close_reason == "test"

    async def test_find_by_transport(self, db_session, host_in_db):
        repo = SessionRepository(db_session)
        await repo.create(host_id=host_in_db.id, transport="smb")
        await repo.create(host_id=host_in_db.id, transport="winrm")
        smb_sessions = await repo.find_by_transport("smb")
        assert len(smb_sessions) >= 1


# =============================================================================
# EventRepository Tests
# =============================================================================


class TestEventRepository:
    """Tests for EventRepository."""

    async def test_add_event(self, db_session):
        repo = EventRepository(db_session)
        event = await repo.add_event(
            action="module.started", severity="info",
            data={"module": "test"},
        )
        assert event.id is not None
        assert event.action == "module.started"

    async def test_search_by_action(self, db_session):
        repo = EventRepository(db_session)
        await repo.add_event(action="module.started", severity="info")
        await repo.add_event(action="module.completed", severity="info")
        results = await repo.search(action="module.started")
        assert len(results) >= 1

    async def test_search_by_severity(self, db_session):
        repo = EventRepository(db_session)
        await repo.add_event(action="test", severity="warning")
        results = await repo.search(severity="warning")
        assert len(results) >= 1

    async def test_count_by_severity(self, db_session):
        repo = EventRepository(db_session)
        await repo.add_event(action="a", severity="info")
        await repo.add_event(action="b", severity="info")
        await repo.add_event(action="c", severity="warning")
        counts = await repo.count_by_severity()
        assert counts.get("info", 0) >= 2
        assert counts.get("warning", 0) >= 1


# =============================================================================
# LootRepository Tests
# =============================================================================


class TestLootRepository:
    """Tests for LootRepository."""

    async def test_create_and_find_by_host(self, db_session, host_in_db):
        repo = LootRepository(db_session)
        await repo.create(
            host_id=host_in_db.id, loot_type="file",
            path="/loot/sam.hive", description="SAM dump",
        )
        loot = await repo.find_by_host(host_in_db.id)
        assert len(loot) >= 1

    async def test_find_by_type(self, db_session, host_in_db):
        repo = LootRepository(db_session)
        await repo.create(host_id=host_in_db.id, loot_type="file", path="/tmp/a")
        await repo.create(host_id=host_in_db.id, loot_type="hash", path="/tmp/b")
        files = await repo.find_by_type("file")
        assert len(files) >= 1
