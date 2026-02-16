"""Integration test scaffolding for full attack chain.

Tests verify that the module chaining pipeline works end-to-end:
- Recon -> Privilege Escalation -> Credential Harvesting flow
- Event propagation through EventBus during chained execution
- Credential store population from module results
- Module result data flows correctly between pipeline stages

These tests use mocks for the transport layer and target interactions
but exercise the real EventBus, CredentialStore, and ModuleResult
infrastructure.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from winxploit.core.event_bus import Event, EventBus
from winxploit.core.module_result import (
    Artifact,
    ArtifactAction,
    ArtifactType,
    CredentialInfo,
    ModuleResult,
    SessionInfo,
)
from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.store import CredentialStore


# =============================================================================
# Fixtures
# =============================================================================


@pytest.fixture
def event_bus():
    """Shared EventBus for the attack chain."""
    return EventBus()


@pytest.fixture
def credential_store():
    """Shared CredentialStore for the attack chain."""
    return CredentialStore()


@pytest.fixture
def mock_session():
    """Mock session object simulating a target connection."""
    session = AsyncMock()
    session.session_id = 1
    session.host = "10.10.10.5"
    session.transport = "smb"
    session.user_context = "CORP\\svc_web"
    session.integrity_level = "Medium"
    return session


# =============================================================================
# Mock Modules
# =============================================================================


class MockReconModule:
    """Simulates a reconnaissance module that discovers services."""

    name = "recon/services/smb_enum"

    async def run(self, session: AsyncMock) -> ModuleResult:
        """Simulate service enumeration."""
        return ModuleResult.ok(
            output="Found 3 SMB shares: ADMIN$, C$, IPC$",
            structured_data={
                "shares": ["ADMIN$", "C$", "IPC$"],
                "os_info": "Windows Server 2019 Build 17763",
                "smb_signing": False,
            },
            mitre_techniques_used=["T1135"],
            next_recommended=[
                "escalate/potato/godpotato",
                "harvest/lsass/secretsdump",
            ],
        )


class MockPrivescModule:
    """Simulates a privilege escalation module."""

    name = "escalate/potato/godpotato"

    async def run(self, session: AsyncMock) -> ModuleResult:
        """Simulate privilege escalation via GodPotato."""
        return ModuleResult.ok(
            output="Successfully escalated to NT AUTHORITY\\SYSTEM",
            sessions_opened=[
                SessionInfo(
                    session_id=2,
                    host="10.10.10.5",
                    transport="smb",
                    user_context="NT AUTHORITY\\SYSTEM",
                    integrity_level="System",
                ),
            ],
            artifacts_created=[
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path="C:\\Windows\\Temp\\godpotato.exe",
                    action=ArtifactAction.UPLOADED,
                    cleanup_command="del C:\\Windows\\Temp\\godpotato.exe",
                    description="GodPotato exploit binary",
                ),
            ],
            mitre_techniques_used=["T1134.001", "T1569.002"],
            next_recommended=["harvest/lsass/secretsdump"],
        )


class MockCredentialHarvestModule:
    """Simulates a credential harvesting module."""

    name = "harvest/lsass/secretsdump"

    async def run(self, session: AsyncMock) -> ModuleResult:
        """Simulate LSASS credential dump."""
        return ModuleResult.ok(
            output="Dumped 3 credentials from LSASS",
            credentials_found=[
                CredentialInfo(
                    cred_type="plaintext",
                    domain="CORP",
                    username="admin",
                    value="Password123!",
                    source="lsass",
                ),
                CredentialInfo(
                    cred_type="ntlm_hash",
                    domain="CORP",
                    username="svc_sql",
                    value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
                    source="lsass",
                ),
                CredentialInfo(
                    cred_type="ntlm_hash",
                    domain="CORP",
                    username="da_admin",
                    value="aad3b435b51404eeaad3b435b51404ee:ffffffffffffffffffffffffffffffff",
                    source="lsass",
                ),
            ],
            mitre_techniques_used=["T1003.001"],
            next_recommended=["lateral/smb/psexec", "lateral/winrm/invoke_command"],
        )


# =============================================================================
# Attack Chain Pipeline
# =============================================================================


async def run_attack_chain(
    event_bus: EventBus,
    credential_store: CredentialStore,
    session: AsyncMock,
) -> dict:
    """Execute a mock attack chain: recon -> privesc -> harvest.

    Returns a summary dict of the chain results.
    """
    chain_results = {
        "stages": [],
        "total_credentials": 0,
        "total_sessions": 0,
        "total_artifacts": 0,
        "all_mitre_techniques": set(),
    }

    # Stage 1: Reconnaissance
    recon = MockReconModule()
    await event_bus.publish(
        "module.started",
        data={"module": recon.name, "stage": "recon"},
    )
    recon_result = await recon.run(session)
    await event_bus.publish(
        "module.completed",
        data={"module": recon.name, "success": recon_result.success},
    )
    chain_results["stages"].append({
        "module": recon.name,
        "success": recon_result.success,
        "output": recon_result.output,
    })
    chain_results["all_mitre_techniques"].update(recon_result.mitre_techniques_used)

    # Stage 2: Privilege Escalation
    privesc = MockPrivescModule()
    await event_bus.publish(
        "module.started",
        data={"module": privesc.name, "stage": "privesc"},
    )
    privesc_result = await privesc.run(session)
    await event_bus.publish(
        "module.completed",
        data={"module": privesc.name, "success": privesc_result.success},
    )
    chain_results["stages"].append({
        "module": privesc.name,
        "success": privesc_result.success,
    })
    chain_results["total_sessions"] += len(privesc_result.sessions_opened)
    chain_results["total_artifacts"] += len(privesc_result.artifacts_created)
    chain_results["all_mitre_techniques"].update(privesc_result.mitre_techniques_used)

    for session_info in privesc_result.sessions_opened:
        await event_bus.publish(
            "session.opened",
            data={"session_id": session_info.session_id, "host": session_info.host},
        )

    # Stage 3: Credential Harvesting
    harvest = MockCredentialHarvestModule()
    await event_bus.publish(
        "module.started",
        data={"module": harvest.name, "stage": "harvest"},
    )
    harvest_result = await harvest.run(session)
    await event_bus.publish(
        "module.completed",
        data={"module": harvest.name, "success": harvest_result.success},
    )
    chain_results["stages"].append({
        "module": harvest.name,
        "success": harvest_result.success,
    })
    chain_results["all_mitre_techniques"].update(harvest_result.mitre_techniques_used)

    # Ingest credentials into the store
    for cred_info in harvest_result.credentials_found:
        cred = Credential(
            type=CredentialType(cred_info.cred_type),
            domain=cred_info.domain,
            username=cred_info.username,
            value=cred_info.value,
            source_module=harvest.name,
            source_host="10.10.10.5",
        )
        await credential_store.add(cred)
        await event_bus.publish(
            "credential.found",
            data={"domain": cred_info.domain, "username": cred_info.username},
        )

    all_creds = await credential_store.list_all()
    chain_results["total_credentials"] = len(all_creds)

    return chain_results


# =============================================================================
# Integration Tests
# =============================================================================


class TestAttackChain:
    """Integration tests for the full attack chain pipeline."""

    @pytest.mark.integration
    async def test_full_chain_execution(self, event_bus, credential_store, mock_session):
        """Test that the full recon -> privesc -> harvest chain completes successfully."""
        results = await run_attack_chain(event_bus, credential_store, mock_session)

        assert len(results["stages"]) == 3
        assert all(stage["success"] for stage in results["stages"])

    @pytest.mark.integration
    async def test_chain_produces_credentials(self, event_bus, credential_store, mock_session):
        """Test that credential harvesting populates the credential store."""
        results = await run_attack_chain(event_bus, credential_store, mock_session)

        assert results["total_credentials"] == 3
        all_creds = await credential_store.list_all()
        usernames = {c.username for c in all_creds}
        assert "admin" in usernames
        assert "svc_sql" in usernames
        assert "da_admin" in usernames

    @pytest.mark.integration
    async def test_chain_produces_sessions(self, event_bus, credential_store, mock_session):
        """Test that privesc module reports opened sessions."""
        results = await run_attack_chain(event_bus, credential_store, mock_session)
        assert results["total_sessions"] == 1

    @pytest.mark.integration
    async def test_chain_produces_artifacts(self, event_bus, credential_store, mock_session):
        """Test that modules report created artifacts."""
        results = await run_attack_chain(event_bus, credential_store, mock_session)
        assert results["total_artifacts"] == 1

    @pytest.mark.integration
    async def test_chain_tracks_mitre_techniques(self, event_bus, credential_store, mock_session):
        """Test that MITRE ATT&CK technique IDs are collected."""
        results = await run_attack_chain(event_bus, credential_store, mock_session)
        techniques = results["all_mitre_techniques"]
        assert "T1135" in techniques      # recon
        assert "T1134.001" in techniques   # privesc
        assert "T1003.001" in techniques   # harvest

    @pytest.mark.integration
    async def test_event_bus_captures_chain_events(self, event_bus, credential_store, mock_session):
        """Test that all chain events are recorded in the EventBus history."""
        await run_attack_chain(event_bus, credential_store, mock_session)

        all_events = event_bus.get_history()

        module_started = [e for e in all_events if e.name == "module.started"]
        module_completed = [e for e in all_events if e.name == "module.completed"]
        cred_found = [e for e in all_events if e.name == "credential.found"]
        session_opened = [e for e in all_events if e.name == "session.opened"]

        assert len(module_started) == 3
        assert len(module_completed) == 3
        assert len(cred_found) == 3
        assert len(session_opened) == 1

    @pytest.mark.integration
    async def test_credential_dedup_in_chain(self, event_bus, credential_store, mock_session):
        """Test that running the chain twice deduplicates credentials."""
        await run_attack_chain(event_bus, credential_store, mock_session)

        # Clear bus history but keep credential store
        event_bus.clear_history()

        # Run chain again (simulating repeated execution)
        results = await run_attack_chain(event_bus, credential_store, mock_session)

        # Credentials should be deduped
        all_creds = await credential_store.list_all()
        assert len(all_creds) == 3

    @pytest.mark.integration
    async def test_event_bus_wildcard_captures_all_module_events(
        self, event_bus, credential_store, mock_session
    ):
        """Test that wildcard subscription captures all module events."""
        captured = []

        async def capture_handler(event: Event):
            captured.append(event)

        event_bus.subscribe("module.*", capture_handler)
        await run_attack_chain(event_bus, credential_store, mock_session)

        assert len(captured) == 6  # 3 started + 3 completed

    @pytest.mark.integration
    async def test_chain_module_recommendations(self, event_bus, credential_store, mock_session):
        """Test that each module suggests next steps."""
        recon = MockReconModule()
        recon_result = await recon.run(mock_session)
        assert "escalate/potato/godpotato" in recon_result.next_recommended

        privesc = MockPrivescModule()
        privesc_result = await privesc.run(mock_session)
        assert "harvest/lsass/secretsdump" in privesc_result.next_recommended

        harvest = MockCredentialHarvestModule()
        harvest_result = await harvest.run(mock_session)
        assert "lateral/smb/psexec" in harvest_result.next_recommended

    @pytest.mark.integration
    async def test_credential_source_tracking(self, event_bus, credential_store, mock_session):
        """Test that credentials track their source module and host."""
        await run_attack_chain(event_bus, credential_store, mock_session)

        all_creds = await credential_store.list_all()
        for cred in all_creds:
            assert cred.source_module == "harvest/lsass/secretsdump"
            assert cred.source_host == "10.10.10.5"
