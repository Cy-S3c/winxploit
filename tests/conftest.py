"""Shared test fixtures for Winxploit test suite."""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from winxploit.database.models import Base
from winxploit.transport.base import CommandResult


@pytest.fixture(scope="session")
def event_loop():
    """Create an event loop for the entire test session."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def tmp_workspace(tmp_path: Path) -> Path:
    """Create a temporary workspace directory."""
    workspace = tmp_path / "test_workspace"
    workspace.mkdir()
    return workspace


@pytest.fixture
def tmp_winxploit_home(tmp_path: Path) -> Path:
    """Create a temporary ~/.winxploit directory structure."""
    home = tmp_path / ".winxploit"
    home.mkdir()
    (home / "workspaces" / "default").mkdir(parents=True)
    (home / "logs").mkdir()
    (home / "binaries" / "potatoes").mkdir(parents=True)
    (home / "modules" / "custom").mkdir(parents=True)
    (home / "scripts").mkdir()
    (home / "loot").mkdir()
    return home


@pytest_asyncio.fixture
async def async_db_engine(tmp_path: Path):
    """Create an async SQLite engine for testing."""
    db_path = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def async_db_session(async_db_engine) -> AsyncSession:
    """Create an async database session for testing."""
    session_factory = async_sessionmaker(async_db_engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
        await session.rollback()


@pytest.fixture
def mock_transport():
    """Create a mock transport for testing."""
    transport = AsyncMock()
    transport.connected = True
    transport.protocol = "smb"
    transport.execute.return_value = MagicMock(
        stdout="NT AUTHORITY\\SYSTEM",
        stderr="",
        return_code=0,
        execution_time=0.1,
    )
    transport.upload.return_value = True
    transport.download.return_value = True
    transport.is_alive.return_value = True
    return transport


@pytest.fixture
def mock_session():
    """Create a mock session object for module testing."""
    session = AsyncMock()
    session.session_id = 1
    session.host = "10.10.10.5"
    session.transport = "smb"
    session.user_context = "CORP\\svc_web"
    session.integrity_level = "Medium"
    session.execute.return_value = CommandResult(
        stdout="NT AUTHORITY\\SYSTEM",
        stderr="",
        return_code=0,
        execution_time=0.0,
    )
    session.upload.return_value = True
    session.download.return_value = True
    return session


@pytest.fixture
def sample_credential_data() -> dict:
    """Sample credential data for testing."""
    return {
        "domain": "CORP",
        "username": "admin",
        "value": "Password123!",
        "type": "plaintext",
        "source_module": "harvest/lsass/secretsdump",
        "source_host": "10.10.10.5",
        "verified": False,
    }


@pytest.fixture
def sample_ntlm_hash() -> str:
    """Sample NTLM hash for testing."""
    return "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"


@pytest.fixture
def sample_host_data() -> dict:
    """Sample host data for testing."""
    return {
        "ip": "10.10.10.5",
        "hostname": "WEB01",
        "os": "Windows Server 2019 Standard Build 17763",
        "domain": "corp.local",
        "os_arch": "x64",
    }


@pytest.fixture
def sample_finding_data() -> dict:
    """Sample finding data for testing."""
    return {
        "title": "SeImpersonatePrivilege on service account",
        "severity": "high",
        "host_ip": "10.10.10.5",
        "description": "The IIS AppPool account has SeImpersonatePrivilege",
        "mitre_techniques": ["T1134.001"],
        "remediation": "Remove SeImpersonatePrivilege from service accounts",
    }
