"""Unit tests for winxploit.session components.

Tests cover:
- SessionStatus and IntegrityLevel enums
- JobStatus enum
- JobManager create/list/cancel lifecycle
- SessionManager create (mocked transport), lookup, close, list, tags, count
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from winxploit.session.job import Job, JobManager, JobStatus
from winxploit.session.manager import SessionManager
from winxploit.session.session import IntegrityLevel, Session, SessionStatus
from winxploit.transport.base import (
    CommandResult,
    Credential,
    TransportConfig,
    TransportProtocol,
)
from winxploit.transport.factory import TransportFactory, TransportPool


# =============================================================================
# SessionStatus Tests
# =============================================================================


class TestSessionStatus:
    """Tests for the SessionStatus enum."""

    def test_active(self):
        assert SessionStatus.ACTIVE.value == "active"

    def test_idle(self):
        assert SessionStatus.IDLE.value == "idle"

    def test_dead(self):
        assert SessionStatus.DEAD.value == "dead"

    def test_closed(self):
        assert SessionStatus.CLOSED.value == "closed"

    def test_all_four_values(self):
        assert len(SessionStatus) == 4


# =============================================================================
# IntegrityLevel Tests
# =============================================================================


class TestIntegrityLevel:
    """Tests for the IntegrityLevel enum."""

    def test_untrusted(self):
        assert IntegrityLevel.UNTRUSTED.value == "Untrusted"

    def test_low(self):
        assert IntegrityLevel.LOW.value == "Low"

    def test_medium(self):
        assert IntegrityLevel.MEDIUM.value == "Medium"

    def test_high(self):
        assert IntegrityLevel.HIGH.value == "High"

    def test_system(self):
        assert IntegrityLevel.SYSTEM.value == "System"

    def test_all_five_values(self):
        assert len(IntegrityLevel) == 5


# =============================================================================
# JobStatus Tests
# =============================================================================


class TestJobStatus:
    """Tests for the JobStatus enum."""

    def test_pending(self):
        assert JobStatus.PENDING.value == "pending"

    def test_running(self):
        assert JobStatus.RUNNING.value == "running"

    def test_completed(self):
        assert JobStatus.COMPLETED.value == "completed"

    def test_failed(self):
        assert JobStatus.FAILED.value == "failed"

    def test_cancelled(self):
        assert JobStatus.CANCELLED.value == "cancelled"

    def test_all_five_values(self):
        assert len(JobStatus) == 5


# =============================================================================
# JobManager Tests
# =============================================================================


class TestJobManager:
    """Tests for the JobManager create/list/cancel lifecycle."""

    async def test_create_job_returns_job_with_sequential_ids(self):
        jm = JobManager()

        async def dummy():
            await asyncio.sleep(10)

        job1 = await jm.create_job(session_id=1, name="scan1", coro=dummy())
        job2 = await jm.create_job(session_id=1, name="scan2", coro=dummy())

        assert job1.id == 1
        assert job2.id == 2
        assert job1.session_id == 1
        assert job1.name == "scan1"

        await jm.shutdown()

    async def test_list_jobs_filter_by_session_id(self):
        jm = JobManager()

        async def dummy():
            await asyncio.sleep(10)

        await jm.create_job(session_id=1, name="job1", coro=dummy())
        await jm.create_job(session_id=2, name="job2", coro=dummy())
        await jm.create_job(session_id=1, name="job3", coro=dummy())

        session1_jobs = jm.list_jobs(session_id=1)
        assert len(session1_jobs) == 2
        assert all(j.session_id == 1 for j in session1_jobs)

        await jm.shutdown()

    async def test_list_jobs_filter_by_status(self):
        jm = JobManager()

        async def quick():
            return "done"

        async def slow():
            await asyncio.sleep(10)

        job_quick = await jm.create_job(session_id=1, name="quick", coro=quick())
        # Give it a moment to complete
        await asyncio.sleep(0.1)

        job_slow = await jm.create_job(session_id=1, name="slow", coro=slow())

        completed = jm.list_jobs(status=JobStatus.COMPLETED)
        assert any(j.id == job_quick.id for j in completed)

        await jm.shutdown()

    async def test_cancel_job_sets_cancelled(self):
        jm = JobManager()

        async def blocking():
            await asyncio.sleep(100)

        job = await jm.create_job(session_id=1, name="cancelme", coro=blocking())
        await asyncio.sleep(0.05)

        result = await jm.cancel_job(job.id)
        assert result is True
        assert job.status is JobStatus.CANCELLED

        await jm.shutdown()

    async def test_cancel_nonexistent_returns_false(self):
        jm = JobManager()
        result = await jm.cancel_job(999)
        assert result is False
        await jm.shutdown()

    async def test_shutdown_cancels_all_running(self):
        jm = JobManager()

        async def blocking():
            await asyncio.sleep(100)

        job1 = await jm.create_job(session_id=1, name="j1", coro=blocking())
        job2 = await jm.create_job(session_id=1, name="j2", coro=blocking())
        await asyncio.sleep(0.05)

        await jm.shutdown()

        assert job1.status is JobStatus.CANCELLED
        assert job2.status is JobStatus.CANCELLED

    async def test_job_is_finished_property(self):
        jm = JobManager()

        async def instant():
            return 42

        job = await jm.create_job(session_id=1, name="instant", coro=instant())
        await asyncio.sleep(0.1)

        assert job.is_finished is True
        assert job.status is JobStatus.COMPLETED
        assert job.result == 42

        await jm.shutdown()

    async def test_job_str(self):
        jm = JobManager()

        async def blocking():
            await asyncio.sleep(100)

        job = await jm.create_job(session_id=1, name="test-job", coro=blocking())
        s = str(job)
        assert "test-job" in s
        assert "session=1" in s

        await jm.shutdown()

    async def test_active_jobs(self):
        jm = JobManager()

        async def blocking():
            await asyncio.sleep(100)

        await jm.create_job(session_id=1, name="j1", coro=blocking())
        await asyncio.sleep(0.05)

        active = jm.active_jobs()
        assert len(active) >= 1

        await jm.shutdown()


# =============================================================================
# SessionManager Tests (all async, heavily mocked)
# =============================================================================


class TestSessionManager:
    """Tests for SessionManager with mocked transports."""

    @pytest.fixture
    def mock_transport(self):
        transport = AsyncMock()
        transport.protocol = TransportProtocol.SMB
        transport.connected = True
        transport.connect = AsyncMock(return_value=True)
        transport.disconnect = AsyncMock()
        transport.is_alive = AsyncMock(return_value=True)
        transport.execute = AsyncMock(
            return_value=CommandResult(stdout="CORP\\admin", return_code=0)
        )
        transport.execute_ps = AsyncMock(
            return_value=CommandResult(stdout="", return_code=0)
        )
        transport._credential = Credential(username="admin", password="pass")
        transport.capabilities = frozenset()
        return transport

    @pytest.fixture
    def mock_pool(self, mock_transport):
        pool = AsyncMock(spec=TransportPool)
        pool.acquire = AsyncMock(return_value=mock_transport)
        pool.release = AsyncMock()
        pool.close_all = AsyncMock()
        return pool

    @pytest.fixture
    def mock_factory(self):
        factory = MagicMock(spec=TransportFactory)
        return factory

    @pytest.fixture
    def mgr(self, mock_factory, mock_pool):
        return SessionManager(
            factory=mock_factory,
            pool=mock_pool,
        )

    async def test_create_session_assigns_sequential_ids(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s1 = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )
            s2 = await mgr.create_session(
                "10.0.0.2", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        assert s1.id == 1
        assert s2.id == 2

    async def test_get_returns_session(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )
        result = mgr.get(s.id)
        assert result is s

    async def test_get_none_for_missing(self, mgr):
        assert mgr.get(999) is None

    async def test_get_or_raise_raises(self, mgr):
        with pytest.raises(KeyError, match="No session with id"):
            mgr.get_or_raise(999)

    async def test_list_sessions_filter_by_host(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )
            await mgr.create_session(
                "10.0.0.2", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        result = mgr.list_sessions(host="10.0.0.1")
        assert len(result) == 1
        assert result[0].host == "10.0.0.1"

    async def test_list_sessions_filter_by_status(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        active = mgr.list_sessions(status=SessionStatus.ACTIVE)
        assert len(active) == 1

        dead = mgr.list_sessions(status=SessionStatus.DEAD)
        assert len(dead) == 0

    async def test_list_sessions_filter_by_protocol(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        smb_sessions = mgr.list_sessions(protocol=TransportProtocol.SMB)
        assert len(smb_sessions) == 1

        ssh_sessions = mgr.list_sessions(protocol=TransportProtocol.SSH)
        assert len(ssh_sessions) == 0

    async def test_list_sessions_filter_by_tag(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred,
                auto_refresh=False, tags=["dc"],
            )

        result = mgr.list_sessions(tag="dc")
        assert len(result) == 1

        result = mgr.list_sessions(tag="web")
        assert len(result) == 0

    async def test_active_sessions_property(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        assert len(mgr.active_sessions) == 1

    async def test_count_property(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        assert mgr.count == 0

        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        assert mgr.count == 1

    async def test_close_session(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        await mgr.close_session(s.id)
        assert s.status is SessionStatus.CLOSED

    async def test_close_all(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )
            await mgr.create_session(
                "10.0.0.2", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        count = await mgr.close_all()
        assert count == 2

    async def test_add_tag(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        mgr.add_tag(s.id, "dc")
        assert "dc" in s.tags

        # Adding same tag again should not duplicate
        mgr.add_tag(s.id, "dc")
        assert s.tags.count("dc") == 1

    async def test_remove_tag(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred,
                auto_refresh=False, tags=["dc", "primary"],
            )

        mgr.remove_tag(s.id, "dc")
        assert "dc" not in s.tags
        assert "primary" in s.tags

        # Removing non-existent tag should not raise
        mgr.remove_tag(s.id, "nonexistent")

    async def test_sessions_by_tag(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred,
                auto_refresh=False, tags=["web"],
            )
            await mgr.create_session(
                "10.0.0.2", TransportProtocol.SMB, cred,
                auto_refresh=False, tags=["dc"],
            )

        web = mgr.sessions_by_tag("web")
        assert len(web) == 1
        assert web[0].host == "10.0.0.1"

    async def test_run_health_check_alive(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        # Transport is_alive returns True
        mock_transport.is_alive = AsyncMock(return_value=True)

        summary = await mgr.run_health_check()
        assert summary["alive"] == 1
        assert summary["dead"] == 0

    async def test_run_health_check_dead(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        # Transport is_alive returns False
        mock_transport.is_alive = AsyncMock(return_value=False)

        summary = await mgr.run_health_check()
        assert summary["dead"] == 1
        assert summary["alive"] == 0

    async def test_run_health_check_closed_skipped(self, mgr, mock_pool, mock_transport):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            s = await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        await mgr.close_session(s.id)
        summary = await mgr.run_health_check()
        assert summary["closed"] == 1
        assert summary["alive"] == 0
        assert summary["dead"] == 0

    async def test_repr(self, mgr, mock_pool):
        cred = Credential(username="admin", password="pass")
        with patch.object(Session, "refresh_info", new_callable=AsyncMock):
            await mgr.create_session(
                "10.0.0.1", TransportProtocol.SMB, cred, auto_refresh=False,
            )

        r = repr(mgr)
        assert "SessionManager" in r
        assert "sessions=1" in r
