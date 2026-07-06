"""
tests.unit.test_relay - Tests for NTLM relay infrastructure
=============================================================
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import pytest

from winxploit.relay.server import CapturedAuth, RelayAttack, RelayConfig
from winxploit.relay.capture import HashCapture, NetNTLMHash, NetNTLMVersion
from winxploit.relay.attacks import RelayResult


# ---------------------------------------------------------------------------
# RelayConfig
# ---------------------------------------------------------------------------


class TestRelayConfig:
    """Tests for the RelayConfig dataclass."""

    def test_default_values(self) -> None:
        cfg = RelayConfig()
        assert cfg.listen_host == "0.0.0.0"
        assert cfg.smb_port == 445
        assert cfg.http_port == 80
        assert cfg.enable_smb is True
        assert cfg.enable_http is True
        assert cfg.targets == []
        assert cfg.attack_type == RelayAttack.LDAP_RBCD
        assert cfg.machine_account == ""
        assert cfg.machine_password == ""
        assert cfg.template == "User"
        assert cfg.command == ""
        assert cfg.domain == ""
        assert cfg.timeout == 300

    def test_custom_config(self) -> None:
        cfg = RelayConfig(
            listen_host="10.0.0.1",
            smb_port=4445,
            http_port=8080,
            enable_smb=False,
            enable_http=True,
            targets=["ldap://dc01.corp.local"],
            attack_type=RelayAttack.ADCS_ESC8,
            machine_account="FAKE01$",
            machine_password="P@ss123!",
            template="Machine",
            command="whoami",
            domain="corp.local",
            timeout=600,
        )
        assert cfg.listen_host == "10.0.0.1"
        assert cfg.smb_port == 4445
        assert cfg.enable_smb is False
        assert cfg.targets == ["ldap://dc01.corp.local"]
        assert cfg.attack_type == RelayAttack.ADCS_ESC8
        assert cfg.template == "Machine"
        assert cfg.timeout == 600


# ---------------------------------------------------------------------------
# RelayAttack enum
# ---------------------------------------------------------------------------


class TestRelayAttack:
    """Tests for the RelayAttack enum."""

    def test_all_values_exist(self) -> None:
        expected = {
            "LDAP_RBCD",
            "LDAP_SHADOW_CRED",
            "LDAP_DCSYNC",
            "ADCS_ESC8",
            "SMB_EXEC",
            "LDAP_ADD_COMPUTER",
            "CAPTURE_ONLY",
        }
        actual = {member.name for member in RelayAttack}
        assert expected == actual

    def test_string_values(self) -> None:
        assert RelayAttack.LDAP_RBCD.value == "ldap_rbcd"
        assert RelayAttack.CAPTURE_ONLY.value == "capture_only"
        assert RelayAttack.ADCS_ESC8.value == "adcs_esc8"
        assert RelayAttack.SMB_EXEC.value == "smb_exec"

    def test_is_strenum(self) -> None:
        # StrEnum members should behave as strings
        assert str(RelayAttack.LDAP_RBCD) == "ldap_rbcd"


# ---------------------------------------------------------------------------
# CapturedAuth
# ---------------------------------------------------------------------------


class TestCapturedAuth:
    """Tests for the CapturedAuth dataclass."""

    def test_creation_defaults(self) -> None:
        auth = CapturedAuth()
        assert auth.username == ""
        assert auth.domain == ""
        assert auth.client_ip == ""
        assert auth.target == ""
        assert auth.hash_data == ""
        assert auth.relayed is False
        assert auth.relay_result == {}
        assert auth.timestamp > 0

    def test_creation_with_fields(self) -> None:
        auth = CapturedAuth(
            username="admin",
            domain="CORP",
            client_ip="10.0.0.50",
            target="ldap://dc01",
            hash_data="admin::CORP:aabb:ccdd:eeff",
            relayed=True,
            relay_result={"action": "rbcd"},
        )
        assert auth.username == "admin"
        assert auth.domain == "CORP"
        assert auth.client_ip == "10.0.0.50"
        assert auth.relayed is True

    def test_to_dict(self) -> None:
        auth = CapturedAuth(username="user1", domain="TEST")
        d = auth.to_dict()
        assert d["username"] == "user1"
        assert d["domain"] == "TEST"
        assert "timestamp" in d
        assert "relayed" in d


# ---------------------------------------------------------------------------
# HashCapture
# ---------------------------------------------------------------------------


class TestHashCapture:
    """Tests for the HashCapture class."""

    def test_empty_capture(self) -> None:
        capture = HashCapture()
        assert len(capture) == 0
        assert capture.hashes == []

    def test_add_hash(self) -> None:
        capture = HashCapture()
        h = capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccddee",
            blob="0101000000000000",
            source_ip="10.0.0.50",
        )
        assert h is not None
        assert len(capture) == 1

    def test_deduplication(self) -> None:
        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccddee",
            blob="0101000000000000",
        )
        # Add same hash again
        result = capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccddee",
            blob="0101000000000000",
        )
        assert result is None  # Duplicate
        assert len(capture) == 1

    def test_export_hashcat(self, tmp_path: Path) -> None:
        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccddee",
            blob="0101000000000000",
        )
        out_file = tmp_path / "hashes.txt"
        count = capture.export_hashcat(out_file)
        assert count == 1
        content = out_file.read_text()
        assert "admin" in content
        assert "CORP" in content

    def test_export_john(self, tmp_path: Path) -> None:
        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="user1",
            domain="DOMAIN",
            server_challenge="aabb",
            ntlm_response="ccdd",
            blob="eeff",
        )
        out_file = tmp_path / "john.txt"
        count = capture.export_john(out_file)
        assert count == 1
        content = out_file.read_text()
        assert "$NETNTLMv2$" in content

    def test_ntlmv1_vs_ntlmv2_detection(self) -> None:
        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv1,
            username="v1user",
            domain="CORP",
            server_challenge="aabbccdd",
            ntlm_response="eeff0011",
            lm_response="22334455",
        )
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="v2user",
            domain="CORP",
            server_challenge="11223344",
            ntlm_response="55667788",
            blob="99aabb",
        )
        assert len(capture.ntlmv1_hashes) == 1
        assert len(capture.ntlmv2_hashes) == 1
        assert capture.ntlmv1_hashes[0].username == "v1user"
        assert capture.ntlmv2_hashes[0].username == "v2user"

    def test_summary_with_unique_users(self) -> None:
        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="aabb",
            ntlm_response="ccdd",
            blob="eeff",
        )
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="user2",
            domain="CORP",
            server_challenge="1122",
            ntlm_response="3344",
            blob="5566",
        )
        summary = capture.summary()
        assert summary["total"] == 2
        assert summary["ntlmv2"] == 2
        assert summary["ntlmv1"] == 0
        assert len(summary["unique_users"]) == 2
        assert "CORP\\admin" in summary["unique_users"]
        assert "CORP\\user2" in summary["unique_users"]

    def test_add_hash_raw(self) -> None:
        capture = HashCapture()
        raw = "admin::CORP:1122334455667788:aabbccddee:0101000000000000"
        h = capture.add_hash_raw(
            hash_type=NetNTLMVersion.NTLMv2,
            raw_hash=raw,
            source_ip="10.0.0.1",
        )
        assert h is not None
        assert h.username == "admin"
        assert h.domain == "CORP"
        assert len(capture) == 1


# ---------------------------------------------------------------------------
# NetNTLMHash
# ---------------------------------------------------------------------------


class TestNetNTLMHash:
    """Tests for the NetNTLMHash dataclass."""

    def test_hashcat_format_v2(self) -> None:
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccddee",
            blob="0101000000000000",
        )
        fmt = h.hashcat_format
        assert "admin" in fmt
        assert "CORP" in fmt
        assert "1122334455667788" in fmt

    def test_hashcat_format_v1(self) -> None:
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv1,
            username="user1",
            domain="DOMAIN",
            server_challenge="aabb",
            ntlm_response="ccdd",
            lm_response="eeff",
        )
        fmt = h.hashcat_format
        assert "user1" in fmt
        assert "DOMAIN" in fmt

    def test_john_format_v2(self) -> None:
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
            server_challenge="aabb",
            ntlm_response="ccdd",
            blob="eeff",
        )
        fmt = h.john_format
        assert "$NETNTLMv2$" in fmt

    def test_john_format_v1(self) -> None:
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv1,
            username="user1",
            domain="DOMAIN",
            server_challenge="aabb",
            ntlm_response="ccdd",
            lm_response="eeff",
        )
        fmt = h.john_format
        assert "$NETNTLMv1$" in fmt

    def test_hashcat_mode_v2(self) -> None:
        h = NetNTLMHash(hash_type=NetNTLMVersion.NTLMv2)
        assert h.hashcat_mode == 5600

    def test_hashcat_mode_v1(self) -> None:
        h = NetNTLMHash(hash_type=NetNTLMVersion.NTLMv1)
        assert h.hashcat_mode == 5500

    def test_raw_hash_used_when_present(self) -> None:
        raw = "admin::CORP:challenge:response:blob"
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv2,
            raw_hash=raw,
        )
        assert h.hashcat_format == raw

    def test_to_dict(self) -> None:
        h = NetNTLMHash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="admin",
            domain="CORP",
        )
        d = h.to_dict()
        assert d["hash_type"] == "net-ntlmv2"
        assert d["username"] == "admin"
        assert d["hashcat_mode"] == 5600


# ---------------------------------------------------------------------------
# RelayResult
# ---------------------------------------------------------------------------


class TestRelayResult:
    """Tests for the RelayResult dataclass."""

    def test_success_creation(self) -> None:
        result = RelayResult(
            success=True,
            details="RBCD configured",
            loot={"target_dn": "CN=DC01"},
            attack_type="ldap_rbcd",
            target="dc01.corp.local",
        )
        assert result.success is True
        assert result.details == "RBCD configured"
        assert result.loot["target_dn"] == "CN=DC01"

    def test_failure_creation(self) -> None:
        result = RelayResult(
            success=False,
            details="LDAP modify failed",
            attack_type="ldap_rbcd",
        )
        assert result.success is False
        assert "LDAP modify failed" in result.details

    def test_to_dict(self) -> None:
        result = RelayResult(success=True, attack_type="smb_exec")
        d = result.to_dict()
        assert d["success"] is True
        assert d["attack_type"] == "smb_exec"
        assert "timestamp" in d

    def test_default_loot_is_empty(self) -> None:
        result = RelayResult(success=False)
        assert result.loot == {}
