"""
tests/unit/test_credential_reload.py
=====================================

TDD tests for warm-reload of persisted credentials at startup.

Covers:
- Fresh store loads all rows from DB (happy path)
- verified, verified_protocols, and admin_on survive the round-trip
- load_from_db does NOT call add() / publish credential.found
- Empty DB returns 0 and leaves store empty
"""

from __future__ import annotations

import pytest
import pytest_asyncio

from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.store import CredentialStore
from winxploit.database.engine import DatabaseEngine
from winxploit.database.repository import CredentialRepository


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def db(tmp_path):
    """Fresh DatabaseEngine backed by a temporary SQLite file."""
    engine = DatabaseEngine.from_sqlite(tmp_path / "reload.db")
    await engine.init()
    yield engine
    await engine.close()


# ---------------------------------------------------------------------------
# Test: basic warm-reload
# ---------------------------------------------------------------------------


async def test_load_from_db_warm_reload(db):
    """Seeded DB rows land in a fresh CredentialStore after load_from_db."""
    async with db.session() as s:
        await CredentialRepository(s).add_credential(
            cred_type="plaintext",
            username="admin",
            value="P@ss",
            domain="CORP",
            source_module="seed",
        )
        await s.commit()

    store = CredentialStore()
    loaded = await store.load_from_db(db)

    assert loaded == 1
    all_creds = await store.list_all()
    assert len(all_creds) == 1
    cred = all_creds[0]
    assert cred.username == "admin"
    assert cred.type == CredentialType.PLAINTEXT


# ---------------------------------------------------------------------------
# Test: verified, verified_protocols, admin_on survive the round-trip
# ---------------------------------------------------------------------------


async def test_load_preserves_verified_and_lists(db):
    """verified, verified_protocols, and admin_on survive the DB round-trip."""
    from winxploit.database.models import Credential as CredModel

    async with db.session() as s:
        orm_cred = CredModel(
            cred_type="plaintext",
            username="verified_user",
            value="V@lue",
            domain="CORP",
            verified=True,
            verified_protocols=["SMB"],
            admin_on_hosts=["10.0.0.5"],
        )
        s.add(orm_cred)
        await s.commit()

    store = CredentialStore()
    loaded = await store.load_from_db(db)
    assert loaded == 1

    all_creds = await store.list_all()
    cred = all_creds[0]
    assert cred.verified is True
    assert "SMB" in cred.verified_protocols
    assert "10.0.0.5" in cred.admin_on


# ---------------------------------------------------------------------------
# Test: no credential.found event is published during warm-reload
# ---------------------------------------------------------------------------


async def test_load_does_not_republish(db):
    """load_from_db must not call add() / publish credential.found."""
    async with db.session() as s:
        await CredentialRepository(s).add_credential(
            cred_type="plaintext",
            username="nopub",
            value="NoRep",
            domain="TEST",
        )
        await s.commit()

    from winxploit.core.event_bus import EventBus
    from winxploit.core.state_recorder import EngagementRecorder

    bus = EventBus()
    store = CredentialStore(event_bus=bus)
    recorder = EngagementRecorder(db, bus)
    recorder.install()

    found_count = 0

    async def _count_found(event):
        nonlocal found_count
        found_count += 1

    bus.subscribe("credential.found", _count_found)

    try:
        loaded = await store.load_from_db(db)
    finally:
        recorder.uninstall()

    assert loaded == 1
    assert found_count == 0, "load_from_db must not publish credential.found"

    # DB should still have exactly ONE credential row — no duplicates
    async with db.session() as s:
        count = await CredentialRepository(s).count()
    assert count == 1


# ---------------------------------------------------------------------------
# Test: empty DB
# ---------------------------------------------------------------------------


async def test_load_from_db_empty(db):
    """An empty DB returns 0 and list_all() is empty."""
    store = CredentialStore()
    loaded = await store.load_from_db(db)
    assert loaded == 0
    all_creds = await store.list_all()
    assert len(all_creds) == 0


# ---------------------------------------------------------------------------
# Test: _next_id advances past loaded ids so a later add() cannot collide
# ---------------------------------------------------------------------------


async def test_load_advances_next_id(db):
    """After warm-reload, a fresh add() must get a new id, not collide."""
    async with db.session() as s:
        row, _ = await CredentialRepository(s).add_credential(
            cred_type="plaintext", username="admin", value="P@ss", domain="CORP",
        )
        await s.commit()
        seeded_id = row.id  # DB primary key preserved on reload

    store = CredentialStore()
    await store.load_from_db(db)

    # A genuinely new credential must NOT reuse the loaded id.
    fresh = await store.add(
        Credential(type=CredentialType.PLAINTEXT, domain="NEW", username="fresh", value="x")
    )
    assert fresh.id != seeded_id
    assert fresh.id > seeded_id
    assert len(await store.list_all()) == 2


# ---------------------------------------------------------------------------
# Test: load_from_db is idempotent (double-load creates no duplicates)
# ---------------------------------------------------------------------------


async def test_load_is_idempotent(db):
    """Calling load_from_db twice loads 0 the second time and does not duplicate."""
    async with db.session() as s:
        await CredentialRepository(s).add_credential(
            cred_type="plaintext", username="once", value="V", domain="CORP",
        )
        await s.commit()

    store = CredentialStore()
    first = await store.load_from_db(db)
    second = await store.load_from_db(db)

    assert first == 1
    assert second == 0
    assert len(await store.list_all()) == 1


# ---------------------------------------------------------------------------
# Test: rows with an unrecognised cred_type are skipped, not fatal
# ---------------------------------------------------------------------------


async def test_load_skips_unknown_cred_type(db):
    """A row with an invalid cred_type is skipped; valid rows still load."""
    async with db.session() as s:
        repo = CredentialRepository(s)
        await repo.add_credential(cred_type="plaintext", username="good", value="V", domain="CORP")
        await repo.add_credential(cred_type="garbage_type", username="bad", value="V", domain="CORP")
        await s.commit()

    store = CredentialStore()
    loaded = await store.load_from_db(db)

    assert loaded == 1  # only the valid row
    usernames = {c.username for c in await store.list_all()}
    assert "good" in usernames
    assert "bad" not in usernames


# ---------------------------------------------------------------------------
# Test: verifying a warm-reloaded credential persists back to the DB
# (regression — EngagementRecorder._cred_db_ids is empty for reloaded creds)
# ---------------------------------------------------------------------------


async def test_verify_persists_for_reloaded_credential(db):
    """mark_verified() on a reloaded credential must reach the DB, not vanish."""
    from winxploit.core.event_bus import EventBus
    from winxploit.core.state_recorder import EngagementRecorder

    async with db.session() as s:
        row, _ = await CredentialRepository(s).add_credential(
            cred_type="plaintext", username="reload_me", value="V", domain="CORP",
        )
        await s.commit()
        seeded_id = row.id

    bus = EventBus()
    recorder = EngagementRecorder(db, bus)
    recorder.install()
    store = CredentialStore(event_bus=bus)
    try:
        await store.load_from_db(db)
        await store.mark_verified(seeded_id, protocol="SMB", admin=True, host="10.0.0.9")
    finally:
        recorder.uninstall()

    async with db.session() as s:
        refreshed = await CredentialRepository(s).get_by_id(seeded_id)
    assert refreshed.verified is True
    assert "SMB" in (refreshed.verified_protocols or [])
    assert "10.0.0.9" in (refreshed.admin_on_hosts or [])


# ---------------------------------------------------------------------------
# Test: source_host_id is resolved to the host IP, and the DB id is preserved
# ---------------------------------------------------------------------------


async def test_load_resolves_source_host_ip_and_preserves_id(db):
    """Warm-reload resolves source_host_id -> Host.ip and keeps the DB id."""
    from winxploit.database.models import Credential as CredModel
    from winxploit.database.models import Host as HostModel

    async with db.session() as s:
        host = HostModel(ip="10.20.30.40")
        s.add(host)
        await s.flush()
        cred = CredModel(
            cred_type="plaintext", domain="CORP", username="hosted",
            value="V", source_host_id=host.id,
        )
        s.add(cred)
        await s.flush()
        seeded_id = cred.id
        await s.commit()

    store = CredentialStore()
    loaded = await store.load_from_db(db)

    assert loaded == 1
    c = (await store.list_all())[0]
    assert c.source_host == "10.20.30.40"  # source_host_id -> Host.ip resolved
    assert c.id == seeded_id  # DB primary key preserved as the in-memory id
