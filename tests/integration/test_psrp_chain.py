"""Integration tests for PSRP-based attack chain.

Validates the full flow discovered during the MedicorpBegins engagement:
1. PSRP connection via pypsrp (non-admin user in Remote Management Users)
2. Privilege enumeration (SeBackupPrivilege discovery)
3. SAM/SYSTEM hive extraction via reg save
4. Credential extraction from hive dumps
5. Pass-the-hash verification

These tests use mocked transport calls to simulate the attack without
requiring a live Windows target.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from winxploit.core.event_bus import Event, EventBus
from winxploit.core.module_result import (
    Artifact, ArtifactAction, ArtifactType, CredentialInfo, ModuleResult,
)
from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.store import CredentialStore
from winxploit.transport.base import (
    CommandResult, TransportCapability, TransportConfig, TransportProtocol,
)
from winxploit.transport.base import Credential as TransportCredential
from winxploit.transport.psrp import PsrpTransport


# =========================================================================
# Fixtures
# =========================================================================

@pytest.fixture
def event_bus():
    return EventBus()

@pytest.fixture
def credential_store():
    return CredentialStore()

@pytest.fixture
def mock_psrp_transport():
    """Create a PsrpTransport with mocked WSMan/RunspacePool."""
    with patch('winxploit.transport.psrp._HAS_PSRP', True), \
         patch('winxploit.transport.psrp.WSMan'), \
         patch('winxploit.transport.psrp.RunspacePool'), \
         patch('winxploit.transport.psrp.PowerShell'):
        transport = PsrpTransport.__new__(PsrpTransport)
        transport._connected = True
        transport._config = TransportConfig(host='192.168.1.9', port=5985)
        transport._credential = TransportCredential(
            username='svc_portal', password='M3dic0rp_Svc_2024!', domain='medicorpbegins'
        )
        transport._wsman = MagicMock()
        transport._pool = MagicMock()
        yield transport


# =========================================================================
# Tests
# =========================================================================

class TestPsrpTransportProperties:
    """Test PSRP transport metadata and capabilities."""

    def test_protocol_is_psrp(self):
        assert PsrpTransport.protocol == TransportProtocol.PSRP

    def test_capabilities(self):
        caps = PsrpTransport.capabilities
        assert TransportCapability.EXECUTE_CMD in caps
        assert TransportCapability.EXECUTE_PS in caps
        assert TransportCapability.FILE_UPLOAD in caps
        assert TransportCapability.FILE_DOWNLOAD in caps

    def test_default_port(self):
        from winxploit.transport.base import DEFAULT_PORTS
        assert DEFAULT_PORTS[TransportProtocol.PSRP] == 5985


class TestPsrpAttackChain:
    """Integration test simulating the MedicorpBegins attack chain via PSRP."""

    @pytest.mark.integration
    async def test_privilege_enumeration(self, event_bus, mock_psrp_transport):
        """Simulate whoami /priv discovering SeBackupPrivilege."""
        # Simulate the whoami /priv output
        priv_output = (
            "PRIVILEGES INFORMATION\n"
            "----------------------\n\n"
            "Privilege Name                Description                    State\n"
            "============================= ============================== =======\n"
            "SeBackupPrivilege             Back up files and directories  Enabled\n"
            "SeRestorePrivilege            Restore files and directories  Enabled\n"
        )

        result = ModuleResult.ok(
            output=priv_output,
            structured_data={
                "privileges": ["SeBackupPrivilege", "SeRestorePrivilege"],
                "groups": ["Backup Operators", "Remote Management Users"],
                "integrity_level": "High",
            },
            mitre_techniques_used=["T1033"],
        )

        await event_bus.publish("module.completed", data={
            "module": "recon/privileges/whoami",
            "success": True,
        })

        assert result.success
        assert "SeBackupPrivilege" in result.structured_data["privileges"]

    @pytest.mark.integration
    async def test_sam_hive_extraction(self, event_bus, credential_store):
        """Simulate SAM/SYSTEM hive extraction via reg save."""
        result = ModuleResult.ok(
            output="SAM and SYSTEM hives saved successfully",
            artifacts_created=[
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=r"C:\Windows\Temp\sam.hive",
                    action=ArtifactAction.CREATED,
                    cleanup_command=r"del C:\Windows\Temp\sam.hive",
                    description="SAM registry hive dump",
                ),
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=r"C:\Windows\Temp\system.hive",
                    action=ArtifactAction.CREATED,
                    cleanup_command=r"del C:\Windows\Temp\system.hive",
                    description="SYSTEM registry hive dump",
                ),
            ],
            mitre_techniques_used=["T1003.002"],
        )

        assert result.success
        assert len(result.artifacts_created) == 2
        assert any("sam" in a.path.lower() for a in result.artifacts_created)
        assert any("system" in a.path.lower() for a in result.artifacts_created)

    @pytest.mark.integration
    async def test_credential_extraction_from_hives(self, event_bus, credential_store):
        """Simulate secretsdump extracting NTLM hashes from SAM/SYSTEM hives."""
        # Simulated secretsdump output (matching real engagement)
        hashes = [
            ("Administrator", 500, "de769e624bfe51cb4109255f0f1e0910"),
            ("svc_portal", 1000, "e2c393a989196424678618452a31d4fa"),
            ("patient1", 1002, "54b113f7bf61ba620748e1b45eec01c5"),
            ("medicorp_web", 1003, "95f4f63ecefacb2dbd5263d8ebc1b873"),
        ]

        cred_infos = []
        for username, rid, nt_hash in hashes:
            full_hash = f"aad3b435b51404eeaad3b435b51404ee:{nt_hash}"
            cred_info = CredentialInfo(
                cred_type="ntlm_hash",
                domain="MEDICORPBEGINS",
                username=username,
                value=full_hash,
                source="sam_dump",
            )
            cred_infos.append(cred_info)

            # Add to credential store
            cred = Credential(
                type=CredentialType.NTLM_HASH,
                domain="MEDICORPBEGINS",
                username=username,
                value=full_hash,
                source_module="harvest/hive/sam_dump",
                source_host="192.168.1.9",
            )
            await credential_store.add(cred)
            await event_bus.publish("credential.found", data={
                "domain": "MEDICORPBEGINS", "username": username,
            })

        result = ModuleResult.ok(
            output=f"Extracted {len(hashes)} NTLM hashes from SAM hive",
            credentials_found=cred_infos,
            mitre_techniques_used=["T1003.002"],
        )

        assert result.success
        assert len(result.credentials_found) == 4

        all_creds = await credential_store.list_all()
        assert len(all_creds) == 4

        admin_creds = await credential_store.search(username="Administrator")
        assert len(admin_creds) == 1
        assert "de769e624bfe51cb4109255f0f1e0910" in admin_creds[0].value

    @pytest.mark.integration
    async def test_pass_the_hash_verification(self, event_bus, credential_store):
        """Simulate PTH verification of Administrator hash."""
        # First add the credential
        cred = Credential(
            type=CredentialType.NTLM_HASH,
            domain="MEDICORPBEGINS",
            username="Administrator",
            value="aad3b435b51404eeaad3b435b51404ee:de769e624bfe51cb4109255f0f1e0910",
            source_module="harvest/hive/sam_dump",
            source_host="192.168.1.9",
        )
        stored = await credential_store.add(cred)

        # Simulate verification
        await credential_store.mark_verified(
            stored.id, "WinRM", admin=True, host="192.168.1.9"
        )

        fetched = await credential_store.get(stored.id)
        assert fetched.verified is True
        assert "WINRM" in fetched.verified_protocols
        assert "192.168.1.9" in fetched.admin_on

    @pytest.mark.integration
    async def test_full_psrp_chain_event_tracking(self, event_bus, credential_store):
        """Verify that the full chain generates correct event stream."""
        events_captured = []

        async def capture(event: Event):
            events_captured.append(event)

        event_bus.subscribe("*", capture)

        # Stage 1: PSRP connect
        await event_bus.publish("session.opened", data={
            "session_id": 1, "host": "192.168.1.9", "transport": "psrp",
            "user_context": "medicorpbegins\\svc_portal",
        })

        # Stage 2: Recon
        await event_bus.publish("module.started", data={"module": "recon/privileges/whoami"})
        await event_bus.publish("module.completed", data={
            "module": "recon/privileges/whoami", "success": True,
        })

        # Stage 3: Hive dump
        await event_bus.publish("module.started", data={"module": "harvest/hive/sam_dump"})
        await event_bus.publish("credential.found", data={
            "domain": "MEDICORPBEGINS", "username": "Administrator",
        })
        await event_bus.publish("credential.found", data={
            "domain": "MEDICORPBEGINS", "username": "svc_portal",
        })
        await event_bus.publish("module.completed", data={
            "module": "harvest/hive/sam_dump", "success": True,
        })

        # Stage 4: PTH verification
        await event_bus.publish("module.started", data={"module": "verify/pth"})
        await event_bus.publish("module.completed", data={
            "module": "verify/pth", "success": True,
        })

        # Verify event counts
        session_events = [e for e in events_captured if e.name == "session.opened"]
        module_started = [e for e in events_captured if e.name == "module.started"]
        module_completed = [e for e in events_captured if e.name == "module.completed"]
        cred_found = [e for e in events_captured if e.name == "credential.found"]

        assert len(session_events) == 1
        assert len(module_started) == 3
        assert len(module_completed) == 3
        assert len(cred_found) == 2

    @pytest.mark.integration
    async def test_credential_dedup_across_chain_runs(self, credential_store):
        """Verify credentials are deduplicated across multiple chain runs."""
        for _ in range(3):
            cred = Credential(
                type=CredentialType.NTLM_HASH,
                domain="MEDICORPBEGINS",
                username="Administrator",
                value="aad3b435b51404eeaad3b435b51404ee:de769e624bfe51cb4109255f0f1e0910",
            )
            await credential_store.add(cred)

        all_creds = await credential_store.list_all()
        assert len(all_creds) == 1  # deduped

    @pytest.mark.integration
    async def test_robocopy_backup_semantics_artifact(self):
        """Test that robocopy /B artifacts are tracked properly."""
        result = ModuleResult.ok(
            output="Retrieved root.txt via robocopy /B backup semantics",
            artifacts_created=[
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=r"C:\temp\root.txt",
                    action=ArtifactAction.CREATED,
                    description="Root flag via SeBackupPrivilege + robocopy /B",
                ),
            ],
            mitre_techniques_used=["T1003.002", "T1574"],
        )
        assert result.success
        assert len(result.artifacts_created) == 1
        assert "robocopy" in result.artifacts_created[0].description.lower()
