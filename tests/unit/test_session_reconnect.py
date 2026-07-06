"""Unit tests for session reconnect / restore-from-DB functionality.

Tests cover:
- to_transport_credential: mapping from store CredentialType to transport DTO fields
- SessionManager.restore_from_db: reads prior active DB sessions, marks them
  'disconnected', and populates _reconnectable
- SessionManager.reconnect: rebuilds a live session using the stored descriptor
  and the credential store
- Edge cases: missing credential_id, unknown db_session_id

Follows the mocked-pool pattern from tests/unit/test_session.py.
pytest asyncio_mode = "auto" (set in pyproject.toml) — no @pytest.mark.asyncio needed.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from winxploit.credentials.credential import Credential as StoreCredential, CredentialType
from winxploit.credentials.store import CredentialStore
from winxploit.database.engine import DatabaseEngine
from winxploit.database.models import Credential as CredentialModel
from winxploit.database.models import Host as HostModel
from winxploit.database.models import Session as SessionModel
from winxploit.session.manager import SessionManager, to_transport_credential
from winxploit.session.session import Session
from winxploit.transport.base import (
    CommandResult,
    Credential as TransportCredential,
    TransportProtocol,
)
from winxploit.transport.factory import TransportPool


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


async def _make_db(tmp_path: Path) -> DatabaseEngine:
    """Create and initialise a temporary SQLite database."""
    db = DatabaseEngine.from_sqlite(tmp_path / "test_reconnect.db")
    await db.init()
    return db


async def _seed_host_and_session(
    db: DatabaseEngine,
    *,
    ip: str = "10.0.0.5",
    transport: str = "smb",
    port: int = 445,
    with_credential: bool = True,
    user_context: str = "CORP\\a",
    integrity_level: str = "High",
    status: str = "active",
) -> tuple[int, int, int | None]:
    """Insert a Host (+ optional Credential) + Session into *db*.

    Returns
    -------
    (host_id, session_id, credential_id)
        ``credential_id`` is ``None`` when *with_credential* is ``False``.

    A real DB credential row is inserted to satisfy the FK constraint
    (``PRAGMA foreign_keys=ON`` is active on this engine).  The in-memory
    :class:`~winxploit.credentials.store.CredentialStore` is a separate
    system; the caller is responsible for seeding it.
    """
    async with db.session() as s:
        host = HostModel(ip=ip)
        s.add(host)
        await s.flush()

        db_cred_id: int | None = None
        if with_credential:
            db_cred = CredentialModel(
                cred_type="plaintext",
                domain="CORP",
                username="admin",
                value="Password1!",
            )
            s.add(db_cred)
            await s.flush()
            db_cred_id = db_cred.id

        sess = SessionModel(
            host_id=host.id,
            transport=transport,
            port=port,
            credential_id=db_cred_id,
            user_context=user_context,
            integrity_level=integrity_level,
            status=status,
        )
        s.add(sess)
        await s.flush()

        host_id: int = host.id
        session_id: int = sess.id
        await s.commit()

    return host_id, session_id, db_cred_id


def _make_pool_and_transport() -> tuple[AsyncMock, AsyncMock]:
    """Return a mocked (pool, transport) pair suitable for SessionManager."""
    mock_transport = AsyncMock()
    mock_transport.protocol = TransportProtocol.SMB
    mock_transport.connected = True
    mock_transport.connect = AsyncMock(return_value=True)
    mock_transport.disconnect = AsyncMock()
    mock_transport.is_alive = AsyncMock(return_value=True)
    mock_transport.execute = AsyncMock(
        return_value=CommandResult(stdout="CORP\\admin", return_code=0)
    )
    mock_transport.execute_ps = AsyncMock(
        return_value=CommandResult(stdout="", return_code=0)
    )
    mock_transport._credential = TransportCredential(username="admin", password="pass")
    mock_transport.capabilities = frozenset()

    mock_pool = AsyncMock(spec=TransportPool)
    mock_pool.acquire = AsyncMock(return_value=mock_transport)
    mock_pool.release = AsyncMock()
    mock_pool.close_all = AsyncMock()

    return mock_pool, mock_transport


# ---------------------------------------------------------------------------
# Tests: to_transport_credential
# ---------------------------------------------------------------------------


class TestToTransportCredential:
    """Unit tests for the module-level helper to_transport_credential."""

    def _cred(self, cred_type: CredentialType, value: str = "secret") -> StoreCredential:
        return StoreCredential(
            type=cred_type,
            domain="CORP",
            username="admin",
            value=value,
        )

    def test_plaintext_maps_to_password(self):
        result = to_transport_credential(self._cred(CredentialType.PLAINTEXT, "P@ssw0rd"))
        assert result.password == "P@ssw0rd"
        assert result.ntlm_hash == ""

    def test_ntlm_hash_maps_to_ntlm_hash(self):
        h = "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"
        result = to_transport_credential(self._cred(CredentialType.NTLM_HASH, h))
        assert result.ntlm_hash == h
        assert result.password == ""

    def test_net_ntlmv1_maps_to_ntlm_hash(self):
        h = "some::ntlmv1:response"
        result = to_transport_credential(self._cred(CredentialType.NET_NTLMV1, h))
        assert result.ntlm_hash == h

    def test_net_ntlmv2_maps_to_ntlm_hash(self):
        h = "some::ntlmv2:response"
        result = to_transport_credential(self._cred(CredentialType.NET_NTLMV2, h))
        assert result.ntlm_hash == h

    def test_aes256_maps_to_aes_key(self):
        key = "a" * 64
        result = to_transport_credential(self._cred(CredentialType.AES256_KEY, key))
        assert result.aes_key == key
        assert result.password == ""

    def test_aes128_maps_to_aes_key(self):
        key = "b" * 32
        result = to_transport_credential(self._cred(CredentialType.AES128_KEY, key))
        assert result.aes_key == key

    def test_kerberos_tgt_maps_to_ticket(self):
        result = to_transport_credential(
            self._cred(CredentialType.KERBEROS_TGT, "/tmp/krb5cc_1000")
        )
        assert result.kerberos_ticket == "/tmp/krb5cc_1000"
        assert result.password == ""

    def test_kerberos_tgs_maps_to_ticket(self):
        result = to_transport_credential(
            self._cred(CredentialType.KERBEROS_TGS, "/tmp/krb5cc_svc")
        )
        assert result.kerberos_ticket == "/tmp/krb5cc_svc"

    def test_ssh_key_maps_to_ssh_key(self):
        result = to_transport_credential(
            self._cred(CredentialType.SSH_KEY, "/home/user/.ssh/id_rsa")
        )
        assert result.ssh_key == "/home/user/.ssh/id_rsa"
        assert result.password == ""

    def test_certificate_maps_to_certificate(self):
        result = to_transport_credential(
            self._cred(CredentialType.CERTIFICATE, "/tmp/client.pfx")
        )
        assert result.certificate == "/tmp/client.pfx"

    def test_username_and_domain_always_copied(self):
        result = to_transport_credential(self._cred(CredentialType.PLAINTEXT, "pass"))
        assert result.username == "admin"
        assert result.domain == "CORP"

    def test_unknown_type_leaves_secrets_blank(self):
        # DPAPI_MASTERKEY has no transport mapping; only identity fields set.
        result = to_transport_credential(
            self._cred(CredentialType.DPAPI_MASTERKEY, "some_master_key")
        )
        assert result.password == ""
        assert result.ntlm_hash == ""
        assert result.aes_key == ""
        assert result.kerberos_ticket == ""
        assert result.ssh_key == ""
        assert result.certificate == ""
        # Identity is always present.
        assert result.username == "admin"
        assert result.domain == "CORP"

    def test_returns_transport_credential_instance(self):
        result = to_transport_credential(self._cred(CredentialType.PLAINTEXT, "x"))
        assert isinstance(result, TransportCredential)


# ---------------------------------------------------------------------------
# Tests: restore_from_db
# ---------------------------------------------------------------------------


class TestRestoreFromDb:
    """Tests for SessionManager.restore_from_db."""

    @pytest.fixture
    def mgr(self):
        pool, _ = _make_pool_and_transport()
        return SessionManager(pool=pool)

    async def test_returns_one_descriptor_per_active_session(
        self, mgr, tmp_path: Path
    ):
        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(
            db, ip="10.0.0.5", transport="smb", port=445
        )
        store = CredentialStore()

        descriptors = await mgr.restore_from_db(db, store)

        assert len(descriptors) == 1
        d = descriptors[0]
        assert d["host"] == "10.0.0.5"
        assert d["transport"] == "smb"
        assert d["port"] == 445
        assert d["db_id"] == db_sess_id

        await db.close()

    async def test_marks_db_rows_disconnected(self, mgr, tmp_path: Path):
        from winxploit.database.repository import SessionRepository

        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(db)
        store = CredentialStore()

        await mgr.restore_from_db(db, store)

        async with db.session() as s:
            row = await SessionRepository(s).get_by_id(db_sess_id)

        assert row is not None
        assert row.status == "disconnected"

        await db.close()

    async def test_populates_reconnectable_dict(self, mgr, tmp_path: Path):
        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(db)
        store = CredentialStore()

        await mgr.restore_from_db(db, store)

        reconnectable = mgr.list_reconnectable()
        assert len(reconnectable) == 1
        assert reconnectable[0]["db_id"] == db_sess_id

        await db.close()

    async def test_skips_already_closed_sessions(self, mgr, tmp_path: Path):
        db = await _make_db(tmp_path)
        await _seed_host_and_session(db, status="closed")
        store = CredentialStore()

        descriptors = await mgr.restore_from_db(db, store)

        assert descriptors == []
        await db.close()

    async def test_empty_db_returns_empty_list(self, mgr, tmp_path: Path):
        db = await _make_db(tmp_path)
        store = CredentialStore()

        descriptors = await mgr.restore_from_db(db, store)

        assert descriptors == []
        await db.close()

    async def test_does_not_crash_on_db_error(self, mgr):
        """If the db object is broken, restore_from_db logs and returns []."""

        class BrokenDb:
            def session(self):
                raise RuntimeError("DB is offline")

        store = CredentialStore()
        descriptors = await mgr.restore_from_db(BrokenDb(), store)
        assert descriptors == []

    async def test_user_context_and_integrity_level_in_descriptor(
        self, mgr, tmp_path: Path
    ):
        db = await _make_db(tmp_path)
        await _seed_host_and_session(
            db,
            user_context="CORP\\svc_sql",
            integrity_level="System",
        )
        store = CredentialStore()

        descriptors = await mgr.restore_from_db(db, store)
        d = descriptors[0]
        assert d["user_context"] == "CORP\\svc_sql"
        assert d["integrity_level"] == "System"

        await db.close()


# ---------------------------------------------------------------------------
# Tests: reconnect
# ---------------------------------------------------------------------------


class TestReconnect:
    """Tests for SessionManager.reconnect."""

    @pytest.fixture
    def pool_and_transport(self):
        return _make_pool_and_transport()

    @pytest.fixture
    def mgr(self, pool_and_transport):
        pool, _ = pool_and_transport
        return SessionManager(pool=pool)

    async def test_reconnect_rebuilds_session(
        self, mgr, pool_and_transport, tmp_path: Path
    ):
        """Reconnect builds a live session and registers it in the manager."""
        pool, _ = pool_and_transport
        db = await _make_db(tmp_path)
        _, db_sess_id, db_cred_id = await _seed_host_and_session(
            db, ip="10.0.0.5", transport="smb", port=445, with_credential=True
        )

        store = CredentialStore()
        store_cred = StoreCredential(
            type=CredentialType.PLAINTEXT,
            domain="CORP",
            username="admin",
            value="Password1!",
        )
        await store.add(store_cred)  # gets in-memory id=1

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.restore_from_db(db, store)
            session = await mgr.reconnect(db_sess_id, store)

        assert session is not None
        assert mgr.count == 1  # one live session registered
        # pool.acquire was called with the SMB protocol
        assert pool.acquire.call_args.args[0] is TransportProtocol.SMB

        await db.close()

    async def test_reconnect_passes_correct_transport_credential(
        self, mgr, pool_and_transport, tmp_path: Path
    ):
        """The transport credential handed to pool.acquire has the right username."""
        pool, _ = pool_and_transport
        db = await _make_db(tmp_path)
        _, db_sess_id, db_cred_id = await _seed_host_and_session(
            db, with_credential=True
        )

        store = CredentialStore()
        await store.add(
            StoreCredential(
                type=CredentialType.PLAINTEXT,
                domain="CORP",
                username="administrator",
                value="P@ssw0rd",
            )
        )  # in-memory id=1

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.restore_from_db(db, store)
            await mgr.reconnect(db_sess_id, store)

        transport_cred = pool.acquire.call_args.args[2]
        assert transport_cred.username == "administrator"
        assert transport_cred.password == "P@ssw0rd"

        await db.close()

    async def test_reconnect_removes_descriptor_from_reconnectable(
        self, mgr, pool_and_transport, tmp_path: Path
    ):
        """After a successful reconnect the descriptor is consumed."""
        pool, _ = pool_and_transport
        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(db, with_credential=True)

        store = CredentialStore()
        await store.add(
            StoreCredential(
                type=CredentialType.PLAINTEXT, domain="CORP",
                username="admin", value="pass",
            )
        )

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.restore_from_db(db, store)
            await mgr.reconnect(db_sess_id, store)

        assert mgr.list_reconnectable() == []

        await db.close()

    async def test_reconnect_missing_credential_id_raises(
        self, mgr, tmp_path: Path
    ):
        """Session row with credential_id=None raises RuntimeError."""
        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(
            db, with_credential=False
        )  # credential_id=None in DB

        store = CredentialStore()
        await mgr.restore_from_db(db, store)

        with pytest.raises(RuntimeError, match="No stored credential"):
            await mgr.reconnect(db_sess_id, store)

        await db.close()

    async def test_reconnect_credential_absent_from_store_raises(
        self, mgr, tmp_path: Path
    ):
        """Credential referenced in DB but absent from the store raises RuntimeError."""
        db = await _make_db(tmp_path)
        _, db_sess_id, _ = await _seed_host_and_session(db, with_credential=True)

        # Empty store — no credential with id=1 loaded.
        store = CredentialStore()
        await mgr.restore_from_db(db, store)

        with pytest.raises(RuntimeError, match="not found in store"):
            await mgr.reconnect(db_sess_id, store)

        await db.close()

    async def test_reconnect_unknown_db_id_raises_key_error(self, mgr):
        """A db_session_id that is not in _reconnectable raises KeyError."""
        store = CredentialStore()
        with pytest.raises(KeyError):
            await mgr.reconnect(9999, store)

    async def test_list_reconnectable_returns_all_descriptors(
        self, mgr, tmp_path: Path
    ):
        db = await _make_db(tmp_path)
        await _seed_host_and_session(db, ip="10.0.0.1", with_credential=True)
        await _seed_host_and_session(db, ip="10.0.0.2", with_credential=True)

        store = CredentialStore()
        await mgr.restore_from_db(db, store)

        reconnectable = mgr.list_reconnectable()
        assert len(reconnectable) == 2
        hosts = {d["host"] for d in reconnectable}
        assert "10.0.0.1" in hosts
        assert "10.0.0.2" in hosts

    async def test_reconnect_resolves_warmloaded_credential_by_db_id(
        self, mgr, pool_and_transport, tmp_path: Path
    ):
        """Full production path: DB creds -> load_from_db (preserves DB primary keys)
        -> restore_from_db -> reconnect. The session references a credential at DB
        id != 1, so a correct reconnect must resolve it through the warm-loaded store
        by its DB id — not by the id=1 coincidence the other reconnect tests rely on.
        """
        pool, _ = pool_and_transport
        db = await _make_db(tmp_path)

        async with db.session() as s:
            host = HostModel(ip="10.0.0.7")
            s.add(host)
            await s.flush()
            # A decoy credential takes DB id=1; the real one takes id=2.
            decoy = CredentialModel(
                cred_type="plaintext", domain="CORP", username="decoy", value="d"
            )
            real = CredentialModel(
                cred_type="plaintext", domain="CORP", username="realsvc", value="Secret!"
            )
            s.add_all([decoy, real])
            await s.flush()
            real_cred_id = real.id
            sess = SessionModel(
                host_id=host.id, transport="smb", port=445,
                credential_id=real_cred_id, user_context="CORP\\realsvc",
                integrity_level="High", status="active",
            )
            s.add(sess)
            await s.flush()
            db_sess_id = sess.id
            await s.commit()

        assert real_cred_id != 1  # guard: rule out the coincidental id

        # Warm-load exactly as production does (preserves DB primary keys as ids).
        store = CredentialStore()
        await store.load_from_db(db)

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.restore_from_db(db, store)
            await mgr.reconnect(db_sess_id, store)

        # The credential handed to the transport must be the one referenced by the
        # session's DB FK (id=2 'realsvc'), resolved via the warm-loaded store —
        # not id=1 'decoy'.
        assert pool.acquire.call_count == 1
        tcred = pool.acquire.call_args.args[2]
        assert tcred.username == "realsvc"
        assert tcred.password == "Secret!"

        await db.close()

        await db.close()
