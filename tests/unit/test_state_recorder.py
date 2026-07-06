"""
tests/unit/test_state_recorder.py
==================================

TDD tests for :class:`winxploit.core.state_recorder.EngagementRecorder`.

Covers:
- ``credential.found`` event persists a Credential row
- CredentialStore.add() via event_bus writes to DB
- Rows survive a "restart" (fresh AsyncSession)
- Every event is mirrored to EventLog via the ``*`` handler
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from sqlalchemy import select

from winxploit.core.event_bus import EventBus
from winxploit.core.state_recorder import EngagementRecorder
from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.store import CredentialStore
from winxploit.database.engine import DatabaseEngine
from winxploit.database.models import Base
from winxploit.database.models import Credential as CredentialModel
from winxploit.database.models import EventLog
from winxploit.database.repository import CredentialRepository, EventRepository


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def db(tmp_path):
    """Fresh DatabaseEngine backed by a temporary SQLite file."""
    engine = DatabaseEngine.from_sqlite(tmp_path / "recorder_test.db")
    await engine.init()
    yield engine
    await engine.close()


@pytest_asyncio.fixture
async def bus():
    """Fresh EventBus per test."""
    return EventBus()


@pytest_asyncio.fixture
async def recorder(db, bus):
    """Installed EngagementRecorder; uninstalls after test."""
    rec = EngagementRecorder(db, bus)
    rec.install()
    yield rec
    rec.uninstall()


# ---------------------------------------------------------------------------
# Test: credential.found event → Credential row in DB
# ---------------------------------------------------------------------------


async def test_credential_found_persists(db, bus, recorder):
    """Publishing credential.found should create a Credential row in the DB."""
    await bus.publish(
        "credential.found",
        data={
            "id": 1,
            "type": "plaintext",
            "domain": "CORP",
            "username": "admin",
            "value": "P@ss",
            "source_module": "test",
            "verified": False,
            "verified_protocols": [],
            "admin_on": [],
            "source_host": None,
            "tags": [],
            "parent_credential_id": None,
        },
    )

    # Verify the row is readable in a fresh session
    async with db.session() as s:
        repo = CredentialRepository(s)
        rows = await repo.find_by_username("admin", domain="CORP")

    assert len(rows) == 1
    row = rows[0]
    assert row.cred_type == "plaintext"
    assert row.domain == "CORP"
    assert row.username == "admin"
    assert row.value == "P@ss"
    assert row.source_module == "test"


# ---------------------------------------------------------------------------
# Test: CredentialStore.add() via event_bus persists to DB
# ---------------------------------------------------------------------------


async def test_store_add_persists_via_recorder(db, bus, recorder):
    """CredentialStore.add() should publish credential.found → DB row."""
    store = CredentialStore(event_bus=bus)
    cred = Credential(
        type=CredentialType.PLAINTEXT,
        domain="CORP",
        username="svc",
        value="Secret1",
    )
    stored = await store.add(cred)
    assert stored.id is not None

    async with db.session() as s:
        rows = await CredentialRepository(s).find_by_username("svc", domain="CORP")

    assert len(rows) == 1
    assert rows[0].value == "Secret1"


# ---------------------------------------------------------------------------
# Test: durability — rows survive "restart" (fresh session)
# ---------------------------------------------------------------------------


async def test_restart_durability(db, bus, recorder):
    """Credentials written via the recorder must be readable in a new session."""
    # Write two credentials
    await bus.publish(
        "credential.found",
        data={
            "id": 10,
            "type": "ntlm_hash",
            "domain": "CORP",
            "username": "krbtgt",
            "value": "aad3b435b51404eeaad3b435b51404ee:deadbeefcafe1234deadbeefcafe1234",
            "source_module": "harvest/lsass",
            "verified": False,
            "verified_protocols": [],
            "admin_on": [],
            "source_host": "10.10.10.1",
            "tags": [],
            "parent_credential_id": None,
        },
    )
    await bus.publish(
        "credential.found",
        data={
            "id": 11,
            "type": "plaintext",
            "domain": "CORP",
            "username": "helpdesk",
            "value": "Summer2024!",
            "source_module": "harvest/lsass",
            "verified": False,
            "verified_protocols": [],
            "admin_on": [],
            "source_host": "10.10.10.1",
            "tags": [],
            "parent_credential_id": None,
        },
    )

    # Open a brand-new session (simulates restart) and read back both rows
    async with db.session() as s:
        result = await s.execute(select(CredentialModel).where(
            CredentialModel.domain == "CORP"
        ))
        rows = result.scalars().all()

    usernames = {r.username for r in rows}
    assert "krbtgt" in usernames
    assert "helpdesk" in usernames


# ---------------------------------------------------------------------------
# Test: every event is mirrored to EventLog
# ---------------------------------------------------------------------------


async def test_eventlog_mirror(db, bus, recorder):
    """The catch-all handler should write every event to EventLog."""
    await bus.publish(
        "module.run",
        data={
            "module": "recon/x",
            "success": True,
            "output": "done",
            "session_id": None,
        },
    )

    async with db.session() as s:
        rows = await EventRepository(s).search(action="module.run", limit=10)

    assert len(rows) >= 1
    assert rows[0].action == "module.run"


# ---------------------------------------------------------------------------
# Test: dedup — publishing the same credential twice yields one DB row
# ---------------------------------------------------------------------------


async def test_credential_dedup(db, bus, recorder):
    """Re-publishing an identical credential should not create a duplicate row."""
    payload = {
        "id": 5,
        "type": "plaintext",
        "domain": "LAB",
        "username": "dup_user",
        "value": "DupPass!",
        "source_module": "test",
        "verified": False,
        "verified_protocols": [],
        "admin_on": [],
        "source_host": None,
        "tags": [],
        "parent_credential_id": None,
    }
    await bus.publish("credential.found", data=payload)
    # Publish again — dedup should prevent a second row
    await bus.publish("credential.found", data={**payload, "id": 6})

    async with db.session() as s:
        rows = await CredentialRepository(s).find_by_username("dup_user", domain="LAB")

    assert len(rows) == 1


# ---------------------------------------------------------------------------
# Test: DB error is swallowed and does not raise from publish()
# ---------------------------------------------------------------------------


async def test_db_error_swallowed(bus):
    """If the DB is None the handlers must not propagate errors."""
    rec = EngagementRecorder(db=None, event_bus=bus)  # type: ignore[arg-type]
    rec.install()
    try:
        # Should complete without raising
        await bus.publish(
            "credential.found",
            data={
                "id": 99,
                "type": "plaintext",
                "domain": "X",
                "username": "ghost",
                "value": "ghost",
                "source_module": "test",
                "verified": False,
                "verified_protocols": [],
                "admin_on": [],
                "source_host": None,
                "tags": [],
                "parent_credential_id": None,
            },
        )
    finally:
        rec.uninstall()


# ---------------------------------------------------------------------------
# Test: install/uninstall removes subscriptions
# ---------------------------------------------------------------------------


def test_uninstall_clears_subs(bus, recorder):
    """uninstall() should remove all subscriptions from the bus."""
    # recorder has 7 subscriptions installed
    count_before = bus.subscription_count
    assert count_before >= 7

    recorder.uninstall()
    assert bus.subscription_count == count_before - 7


# ---------------------------------------------------------------------------
# Test: cmd_run ingests a module's credentials_found into the store AND the DB
# (the headline durability behaviour — harvested creds are no longer dropped)
# ---------------------------------------------------------------------------


async def test_cmd_run_ingests_credentials(db, bus, recorder):
    """cmd_run must convert result.credentials_found -> Credential -> store.add,
    which (via the recorder) persists a row to the DB."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from winxploit.console.commands import cmd_run
    from winxploit.core.module_result import CredentialInfo, ModuleResult

    class _FakeModule:
        name = "credential/lsass/fake"

        def validate_options(self):
            return []

        async def run(self, session):
            return ModuleResult.ok(
                output="dumped 1 secret",
                credentials_found=[
                    CredentialInfo(
                        cred_type="ntlm_hash",
                        domain="CORP",
                        username="admin",
                        value="aad3b435b51404eeaad3b435b51404ee:deadbeefcafe1234deadbeefcafe1234",
                        source="lsass",
                    )
                ],
            )

    store = CredentialStore(event_bus=bus)
    console = SimpleNamespace(
        current_module=_FakeModule(),
        output=MagicMock(),
        event_bus=bus,
        session_manager=MagicMock(),
        credential_store=store,
    )

    await cmd_run(console, [])

    # (1) landed in the in-memory store
    all_creds = await store.list_all()
    assert any(c.username == "admin" for c in all_creds)

    # (2) persisted to the DB via the recorder (survives a fresh session)
    async with db.session() as s:
        rows = await CredentialRepository(s).find_by_username("admin", domain="CORP")
    assert len(rows) == 1
    assert rows[0].cred_type == "ntlm_hash"
