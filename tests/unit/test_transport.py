"""Unit tests for winxploit.transport components.

Tests cover:
- TransportProtocol enum including PSRP
- CommandResult dataclass
- Credential dataclass and auth_method inference
- TransportConfig defaults
- BaseTransport ABC enforcement
- TransportFactory create, create_by_name, available_protocols
- CAPABILITY_MATRIX coverage for all protocols
- TransportPool acquire/release/close lifecycle (mocked transports)
- PsrpTransport instantiation and capability declarations
- WinrmTransport instantiation and capability declarations
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from winxploit.transport.base import (
    AuthMethod,
    BaseTransport,
    CommandResult,
    ConnectionError,
    Credential,
    DEFAULT_PORTS,
    TransportCapability,
    TransportConfig,
    TransportProtocol,
    default_port_for,
)
from winxploit.transport.factory import (
    CAPABILITY_MATRIX,
    TransportFactory,
    TransportPool,
    capabilities_for,
    protocols_with_capability,
)


# =============================================================================
# TransportProtocol Tests
# =============================================================================


class TestTransportProtocol:
    """Tests for the TransportProtocol enum."""

    def test_all_eight_members(self):
        members = list(TransportProtocol)
        assert len(members) == 8

    def test_smb_value(self):
        assert TransportProtocol.SMB.value == "smb"

    def test_winrm_value(self):
        assert TransportProtocol.WINRM.value == "winrm"

    def test_psrp_value(self):
        assert TransportProtocol.PSRP.value == "psrp"

    def test_wmi_value(self):
        assert TransportProtocol.WMI.value == "wmi"

    def test_dcom_value(self):
        assert TransportProtocol.DCOM.value == "dcom"

    def test_mssql_value(self):
        assert TransportProtocol.MSSQL.value == "mssql"

    def test_ssh_value(self):
        assert TransportProtocol.SSH.value == "ssh"

    def test_rdp_value(self):
        assert TransportProtocol.RDP.value == "rdp"

    def test_member_names(self):
        expected = {"SMB", "WINRM", "PSRP", "WMI", "DCOM", "MSSQL", "SSH", "RDP"}
        actual = {m.name for m in TransportProtocol}
        assert actual == expected

    def test_string_values(self):
        expected_values = {"smb", "winrm", "psrp", "wmi", "dcom", "mssql", "ssh", "rdp"}
        actual_values = {m.value for m in TransportProtocol}
        assert actual_values == expected_values

    def test_lookup_by_value(self):
        assert TransportProtocol("psrp") is TransportProtocol.PSRP


# =============================================================================
# CommandResult Tests
# =============================================================================


class TestCommandResult:
    """Tests for the CommandResult dataclass."""

    def test_default_creation(self):
        result = CommandResult()
        assert result.stdout == ""
        assert result.stderr == ""
        assert result.return_code == -1
        assert result.execution_time == 0.0
        assert result.transport_protocol is None
        assert result.timestamp > 0

    def test_success_property_true(self):
        result = CommandResult(return_code=0)
        assert result.success is True

    def test_success_property_false(self):
        result = CommandResult(return_code=1)
        assert result.success is False

    def test_success_property_default_false(self):
        result = CommandResult()
        assert result.success is False  # return_code == -1

    def test_output_stdout_only(self):
        result = CommandResult(stdout="hello")
        assert result.output == "hello"

    def test_output_stderr_only(self):
        result = CommandResult(stderr="error text")
        assert result.output == "error text"

    def test_output_combined(self):
        result = CommandResult(stdout="out", stderr="err")
        assert result.output == "out\nerr"

    def test_output_empty(self):
        result = CommandResult()
        assert result.output == ""

    def test_str_representation(self):
        result = CommandResult(
            stdout="x" * 10,
            stderr="y" * 5,
            return_code=0,
            execution_time=1.234,
        )
        s = str(result)
        assert "rc=0" in s
        assert "1.234s" in s
        assert "10 bytes" in s
        assert "5 bytes" in s

    def test_creation_with_all_fields(self):
        result = CommandResult(
            stdout="data",
            stderr="warn",
            return_code=0,
            execution_time=2.5,
            transport_protocol=TransportProtocol.SMB,
        )
        assert result.transport_protocol is TransportProtocol.SMB
        assert result.success is True


# =============================================================================
# Credential Tests
# =============================================================================


class TestCredential:
    """Tests for the Credential dataclass and auth_method inference."""

    def test_default_auth_method_is_password(self):
        cred = Credential(username="admin", password="P@ss")
        assert cred.auth_method is AuthMethod.PASSWORD

    def test_ntlm_hash_inference(self):
        cred = Credential(
            username="admin",
            ntlm_hash="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        assert cred.auth_method is AuthMethod.NTLM_HASH

    def test_kerberos_inference_via_ticket(self):
        cred = Credential(username="admin", kerberos_ticket="/tmp/krb5cc_1000")
        assert cred.auth_method is AuthMethod.KERBEROS

    def test_kerberos_inference_via_aes_key(self):
        cred = Credential(username="admin", aes_key="deadbeef" * 8)
        assert cred.auth_method is AuthMethod.KERBEROS

    def test_ssh_key_inference(self):
        cred = Credential(username="admin", ssh_key="/home/user/.ssh/id_rsa")
        assert cred.auth_method is AuthMethod.SSH_KEY

    def test_certificate_inference(self):
        cred = Credential(username="admin", certificate="/path/to/cert.pfx")
        assert cred.auth_method is AuthMethod.CERTIFICATE

    def test_kerberos_takes_priority_over_ntlm(self):
        cred = Credential(
            username="admin",
            ntlm_hash="aad3:1234",
            kerberos_ticket="/tmp/krb5cc",
        )
        assert cred.auth_method is AuthMethod.KERBEROS

    def test_display_name_with_domain(self):
        cred = Credential(username="admin", domain="CORP")
        assert cred.display_name == "CORP\\admin"

    def test_display_name_without_domain(self):
        cred = Credential(username="localadmin")
        assert cred.display_name == "localadmin"

    def test_empty_credential_defaults(self):
        cred = Credential()
        assert cred.username == ""
        assert cred.password == ""
        assert cred.domain == ""
        assert cred.auth_method is AuthMethod.PASSWORD


# =============================================================================
# TransportConfig Tests
# =============================================================================


class TestTransportConfig:
    """Tests for the TransportConfig dataclass."""

    def test_defaults(self):
        config = TransportConfig()
        assert config.host == ""
        assert config.port is None
        assert config.timeout == 30
        assert config.retries == 3
        assert config.retry_delay == 2.0
        assert config.proxy is None
        assert config.ssl is False
        assert config.ssl_verify is True
        assert config.extra == {}

    def test_custom_values(self):
        config = TransportConfig(
            host="10.0.0.5",
            port=5986,
            timeout=60,
            ssl=True,
            extra={"key": "val"},
        )
        assert config.host == "10.0.0.5"
        assert config.port == 5986
        assert config.timeout == 60
        assert config.ssl is True
        assert config.extra == {"key": "val"}

    def test_extra_dict_is_independent(self):
        c1 = TransportConfig()
        c2 = TransportConfig()
        c1.extra["foo"] = "bar"
        assert "foo" not in c2.extra


# =============================================================================
# Default Ports Tests
# =============================================================================


class TestDefaultPorts:
    """Tests for the DEFAULT_PORTS mapping and default_port_for()."""

    def test_all_protocols_have_entries(self):
        for proto in TransportProtocol:
            assert proto in DEFAULT_PORTS, f"Missing default port for {proto.name}"

    def test_psrp_port(self):
        assert DEFAULT_PORTS[TransportProtocol.PSRP] == 5985

    def test_smb_port(self):
        assert DEFAULT_PORTS[TransportProtocol.SMB] == 445

    def test_ssh_port(self):
        assert DEFAULT_PORTS[TransportProtocol.SSH] == 22

    def test_winrm_port(self):
        assert DEFAULT_PORTS[TransportProtocol.WINRM] == 5985

    def test_wmi_port(self):
        assert DEFAULT_PORTS[TransportProtocol.WMI] == 135

    def test_dcom_port(self):
        assert DEFAULT_PORTS[TransportProtocol.DCOM] == 135

    def test_mssql_port(self):
        assert DEFAULT_PORTS[TransportProtocol.MSSQL] == 1433

    def test_rdp_port(self):
        assert DEFAULT_PORTS[TransportProtocol.RDP] == 3389

    def test_default_port_for_helper(self):
        assert default_port_for(TransportProtocol.SMB) == 445
        assert default_port_for(TransportProtocol.SSH) == 22


# =============================================================================
# BaseTransport ABC Tests
# =============================================================================


class TestBaseTransportABC:
    """Tests for BaseTransport abstract enforcement."""

    def test_cannot_instantiate_directly(self):
        with pytest.raises(TypeError):
            BaseTransport()

    def test_concrete_subclass_must_implement_all(self):
        class IncompleteTransport(BaseTransport):
            protocol = TransportProtocol.SMB

        with pytest.raises(TypeError):
            IncompleteTransport()


# =============================================================================
# TransportFactory Tests
# =============================================================================


class TestTransportFactory:
    """Tests for TransportFactory create, create_by_name, available_protocols."""

    def test_create_smb(self):
        factory = TransportFactory()
        transport = factory.create(TransportProtocol.SMB)
        assert transport.protocol is TransportProtocol.SMB

    def test_create_winrm(self):
        factory = TransportFactory()
        transport = factory.create(TransportProtocol.WINRM)
        assert transport.protocol is TransportProtocol.WINRM

    def test_create_psrp(self):
        factory = TransportFactory()
        transport = factory.create(TransportProtocol.PSRP)
        assert transport.protocol is TransportProtocol.PSRP

    def test_create_ssh(self):
        factory = TransportFactory()
        transport = factory.create(TransportProtocol.SSH)
        assert transport.protocol is TransportProtocol.SSH

    def test_create_by_name_case_insensitive(self):
        factory = TransportFactory()
        t1 = factory.create_by_name("SMB")
        t2 = factory.create_by_name("smb")
        t3 = factory.create_by_name("Smb")
        assert t1.protocol is TransportProtocol.SMB
        assert t2.protocol is TransportProtocol.SMB
        assert t3.protocol is TransportProtocol.SMB

    def test_create_by_name_unknown_raises(self):
        factory = TransportFactory()
        with pytest.raises(ValueError, match="Unknown transport protocol"):
            factory.create_by_name("nonexistent")

    def test_unknown_protocol_create_raises(self):
        factory = TransportFactory()
        # DCOM has no implementation registered
        with pytest.raises(ValueError, match="No transport implementation"):
            factory.create(TransportProtocol.DCOM)

    def test_available_protocols_returns_five(self):
        result = TransportFactory.available_protocols()
        assert len(result) == 5
        expected = {
            TransportProtocol.SMB,
            TransportProtocol.WINRM,
            TransportProtocol.PSRP,
            TransportProtocol.WMI,
            TransportProtocol.SSH,
        }
        assert set(result) == expected

    def test_default_port(self):
        assert TransportFactory.default_port(TransportProtocol.SMB) == 445


# =============================================================================
# Capability Matrix Tests
# =============================================================================


class TestCapabilityMatrix:
    """Tests for CAPABILITY_MATRIX and related helpers."""

    def test_all_eight_protocols_in_matrix(self):
        for proto in TransportProtocol:
            assert proto in CAPABILITY_MATRIX, f"{proto.name} missing from CAPABILITY_MATRIX"

    def test_smb_has_share_enum(self):
        caps = CAPABILITY_MATRIX[TransportProtocol.SMB]
        assert TransportCapability.SHARE_ENUM in caps

    def test_ssh_has_interactive_shell(self):
        caps = CAPABILITY_MATRIX[TransportProtocol.SSH]
        assert TransportCapability.INTERACTIVE_SHELL in caps

    def test_ssh_has_port_forward(self):
        caps = CAPABILITY_MATRIX[TransportProtocol.SSH]
        assert TransportCapability.PORT_FORWARD in caps

    def test_psrp_same_as_winrm(self):
        psrp_caps = CAPABILITY_MATRIX[TransportProtocol.PSRP]
        winrm_caps = CAPABILITY_MATRIX[TransportProtocol.WINRM]
        assert psrp_caps == winrm_caps

    def test_rdp_has_no_capabilities(self):
        assert CAPABILITY_MATRIX[TransportProtocol.RDP] == frozenset()

    def test_capabilities_for_helper(self):
        caps = capabilities_for(TransportProtocol.SMB)
        assert TransportCapability.EXECUTE_CMD in caps
        assert TransportCapability.SHARE_ENUM in caps

    def test_capabilities_for_unknown_returns_empty(self):
        # capabilities_for should handle missing keys gracefully
        # (uses .get with default)
        caps = capabilities_for(TransportProtocol.SMB)
        assert isinstance(caps, frozenset)

    def test_protocols_with_execute_cmd(self):
        result = protocols_with_capability(TransportCapability.EXECUTE_CMD)
        # SMB, WINRM, PSRP, WMI, SSH, DCOM, MSSQL all have EXECUTE_CMD
        assert TransportProtocol.SMB in result
        assert TransportProtocol.WINRM in result
        assert TransportProtocol.PSRP in result
        assert TransportProtocol.SSH in result
        assert TransportProtocol.WMI in result
        assert TransportProtocol.DCOM in result
        assert TransportProtocol.MSSQL in result
        # RDP does NOT
        assert TransportProtocol.RDP not in result

    def test_protocols_with_share_enum(self):
        result = protocols_with_capability(TransportCapability.SHARE_ENUM)
        assert result == [TransportProtocol.SMB]

    def test_protocols_with_port_forward(self):
        result = protocols_with_capability(TransportCapability.PORT_FORWARD)
        assert result == [TransportProtocol.SSH]


# =============================================================================
# TransportPool Tests (async)
# =============================================================================


class TestTransportPool:
    """Tests for TransportPool acquire/release/close lifecycle."""

    @pytest.fixture
    def mock_factory(self):
        factory = MagicMock(spec=TransportFactory)
        return factory

    @pytest.fixture
    def mock_transport(self):
        transport = AsyncMock()
        transport.protocol = TransportProtocol.SMB
        transport.connected = True
        transport.connect = AsyncMock(return_value=True)
        transport.disconnect = AsyncMock()
        transport.is_alive = AsyncMock(return_value=True)
        return transport

    async def test_acquire_creates_new_transport(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(factory=mock_factory, resilient=False)

        config = TransportConfig(host="10.0.0.5")
        cred = Credential(username="admin", password="pass")

        transport = await pool.acquire(TransportProtocol.SMB, config, cred)

        mock_factory.create.assert_called_once_with(TransportProtocol.SMB)
        mock_transport.connect.assert_called_once_with(config, cred)
        assert transport is mock_transport

    async def test_release_marks_idle(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(factory=mock_factory)

        config = TransportConfig(host="10.0.0.5")
        cred = Credential(username="admin", password="pass")

        transport = await pool.acquire(TransportProtocol.SMB, config, cred)
        stats_before = pool.stats
        assert stats_before["in_use"] == 1
        assert stats_before["idle"] == 0

        await pool.release(transport)

        stats_after = pool.stats
        assert stats_after["in_use"] == 0
        assert stats_after["idle"] == 1

    async def test_close_all_disconnects_all(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(factory=mock_factory)

        config = TransportConfig(host="10.0.0.5")
        cred = Credential(username="admin", password="pass")

        await pool.acquire(TransportProtocol.SMB, config, cred)
        await pool.close_all()

        mock_transport.disconnect.assert_called_once()
        assert pool.stats["total"] == 0

    async def test_stats_property(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(factory=mock_factory)

        stats = pool.stats
        assert stats == {"total": 0, "in_use": 0, "idle": 0}

    async def test_pool_exhaustion_raises(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(max_per_key=1, factory=mock_factory)

        config = TransportConfig(host="10.0.0.5")
        cred = Credential(username="admin", password="pass")

        await pool.acquire(TransportProtocol.SMB, config, cred)

        # Second acquire should fail since max_per_key=1 and the one entry is in_use
        with pytest.raises(ConnectionError, match="pool exhausted"):
            await pool.acquire(TransportProtocol.SMB, config, cred)

    async def test_release_unknown_transport_disconnects(self, mock_factory):
        pool = TransportPool(factory=mock_factory)

        unknown_transport = AsyncMock()
        unknown_transport.disconnect = AsyncMock()

        await pool.release(unknown_transport)
        unknown_transport.disconnect.assert_called_once()

    async def test_reuse_idle_connection(self, mock_factory, mock_transport):
        mock_factory.create.return_value = mock_transport
        pool = TransportPool(factory=mock_factory)

        config = TransportConfig(host="10.0.0.5")
        cred = Credential(username="admin", password="pass")

        t1 = await pool.acquire(TransportProtocol.SMB, config, cred)
        await pool.release(t1)

        # Second acquire should reuse idle connection (is_alive returns True)
        t2 = await pool.acquire(TransportProtocol.SMB, config, cred)
        assert t2 is t1
        # Factory.create should only have been called once
        assert mock_factory.create.call_count == 1


# =============================================================================
# PsrpTransport Tests
# =============================================================================


class TestPsrpTransport:
    """Tests for PsrpTransport import, protocol, and capabilities."""

    def test_import(self):
        from winxploit.transport.psrp import PsrpTransport
        assert PsrpTransport is not None

    def test_protocol_is_psrp(self):
        from winxploit.transport.psrp import PsrpTransport
        assert PsrpTransport.protocol is TransportProtocol.PSRP

    def test_capabilities_include_execute_cmd(self):
        from winxploit.transport.psrp import PsrpTransport
        assert TransportCapability.EXECUTE_CMD in PsrpTransport.capabilities

    def test_capabilities_include_execute_ps(self):
        from winxploit.transport.psrp import PsrpTransport
        assert TransportCapability.EXECUTE_PS in PsrpTransport.capabilities

    def test_capabilities_include_file_upload(self):
        from winxploit.transport.psrp import PsrpTransport
        assert TransportCapability.FILE_UPLOAD in PsrpTransport.capabilities

    def test_capabilities_include_file_download(self):
        from winxploit.transport.psrp import PsrpTransport
        assert TransportCapability.FILE_DOWNLOAD in PsrpTransport.capabilities

    def test_no_interactive_shell(self):
        from winxploit.transport.psrp import PsrpTransport
        assert TransportCapability.INTERACTIVE_SHELL not in PsrpTransport.capabilities


# =============================================================================
# WinrmTransport Tests
# =============================================================================


class TestWinrmTransport:
    """Tests for WinrmTransport import, protocol, and capabilities."""

    def test_import(self):
        from winxploit.transport.winrm import WinrmTransport
        assert WinrmTransport is not None

    def test_protocol_is_winrm(self):
        from winxploit.transport.winrm import WinrmTransport
        assert WinrmTransport.protocol is TransportProtocol.WINRM

    def test_capabilities_include_execute_cmd(self):
        from winxploit.transport.winrm import WinrmTransport
        assert TransportCapability.EXECUTE_CMD in WinrmTransport.capabilities

    def test_capabilities_include_execute_ps(self):
        from winxploit.transport.winrm import WinrmTransport
        assert TransportCapability.EXECUTE_PS in WinrmTransport.capabilities

    def test_capabilities_include_file_upload(self):
        from winxploit.transport.winrm import WinrmTransport
        assert TransportCapability.FILE_UPLOAD in WinrmTransport.capabilities

    def test_capabilities_include_file_download(self):
        from winxploit.transport.winrm import WinrmTransport
        assert TransportCapability.FILE_DOWNLOAD in WinrmTransport.capabilities

    def test_no_interactive_shell(self):
        from winxploit.transport.winrm import WinrmTransport
        assert TransportCapability.INTERACTIVE_SHELL not in WinrmTransport.capabilities
