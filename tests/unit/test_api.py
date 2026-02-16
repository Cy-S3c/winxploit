"""Unit tests for winxploit.api components.

Tests cover:
- API schema validation patterns
- API key generation and validation
- Route handler logic with mock data
- Request/response models

Since the API module is currently a stub, these tests validate the patterns
and data structures that the API layer will implement, using Pydantic models
and mock handlers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import BaseModel, Field, ValidationError, field_validator


# =============================================================================
# API Schema Models (Pydantic v2)
# =============================================================================


class HostSchema(BaseModel):
    """Schema for host data in API requests/responses."""
    ip: str
    hostname: Optional[str] = None
    os: Optional[str] = None
    domain: Optional[str] = None
    is_domain_controller: bool = False


class ServiceSchema(BaseModel):
    """Schema for service data."""
    host_id: int
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    name: Optional[str] = None
    state: str = "open"


class CredentialSchema(BaseModel):
    """Schema for credential data."""
    cred_type: str
    domain: Optional[str] = None
    username: str
    value: str
    source_module: Optional[str] = None
    verified: bool = False

    @field_validator("cred_type")
    @classmethod
    def validate_cred_type(cls, v: str) -> str:
        valid_types = {
            "plaintext", "ntlm_hash", "kerberos_tgt", "kerberos_tgs",
            "net_ntlmv1", "net_ntlmv2", "certificate", "ssh_key",
            "aes128_key", "aes256_key", "dpapi_masterkey",
        }
        if v.lower() not in valid_types:
            raise ValueError(f"Invalid credential type: {v}")
        return v.lower()


class ModuleRunSchema(BaseModel):
    """Schema for module execution request."""
    module_name: str
    session_id: int
    options: dict[str, Any] = Field(default_factory=dict)


class FindingSchema(BaseModel):
    """Schema for security findings."""
    title: str = Field(min_length=1, max_length=512)
    severity: str
    host_ip: Optional[str] = None
    description: Optional[str] = None
    mitre_techniques: list[str] = Field(default_factory=list)
    remediation: Optional[str] = None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        valid = {"critical", "high", "medium", "low", "info"}
        if v.lower() not in valid:
            raise ValueError(f"Invalid severity: {v}")
        return v.lower()


class PaginatedResponse(BaseModel):
    """Generic paginated response wrapper."""
    items: list[Any]
    total: int
    offset: int = 0
    limit: int = 50


class APIKeyInfo(BaseModel):
    """API key metadata."""
    key_id: str
    key_hash: str
    name: str
    created_at: datetime
    permissions: list[str] = Field(default_factory=lambda: ["read"])
    active: bool = True


# =============================================================================
# API Key Manager (Mock)
# =============================================================================


class MockAPIKeyManager:
    """Mock API key generation and validation."""

    def __init__(self):
        self._keys: dict[str, APIKeyInfo] = {}
        self._secret = secrets.token_hex(32)

    def generate_key(self, name: str, permissions: list[str] | None = None) -> tuple[str, APIKeyInfo]:
        """Generate a new API key and return (raw_key, key_info)."""
        raw_key = f"wxp_{secrets.token_hex(32)}"
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        key_id = secrets.token_hex(8)

        info = APIKeyInfo(
            key_id=key_id,
            key_hash=key_hash,
            name=name,
            created_at=datetime.now(timezone.utc),
            permissions=permissions or ["read"],
            active=True,
        )
        self._keys[key_id] = info
        return raw_key, info

    def validate_key(self, raw_key: str) -> APIKeyInfo | None:
        """Validate an API key and return its info, or None if invalid."""
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        for info in self._keys.values():
            if info.key_hash == key_hash and info.active:
                return info
        return None

    def revoke_key(self, key_id: str) -> bool:
        """Revoke an API key."""
        if key_id in self._keys:
            self._keys[key_id].active = False
            return True
        return False

    def list_keys(self) -> list[APIKeyInfo]:
        """List all active keys."""
        return [k for k in self._keys.values() if k.active]


# =============================================================================
# Mock Route Handlers
# =============================================================================


class MockAPIHandlers:
    """Mock route handlers that simulate API endpoint logic."""

    def __init__(self):
        self.hosts: list[dict] = []
        self.credentials: list[dict] = []
        self.findings: list[dict] = []

    async def list_hosts(self, offset: int = 0, limit: int = 50) -> dict:
        page = self.hosts[offset:offset + limit]
        return {
            "items": page,
            "total": len(self.hosts),
            "offset": offset,
            "limit": limit,
        }

    async def get_host(self, host_id: int) -> dict | None:
        for host in self.hosts:
            if host.get("id") == host_id:
                return host
        return None

    async def create_host(self, data: dict) -> dict:
        host = {**data, "id": len(self.hosts) + 1}
        self.hosts.append(host)
        return host

    async def create_finding(self, data: dict) -> dict:
        finding = {**data, "id": len(self.findings) + 1}
        self.findings.append(finding)
        return finding

    async def search_credentials(
        self, domain: str | None = None, cred_type: str | None = None
    ) -> list[dict]:
        results = self.credentials
        if domain:
            results = [c for c in results if c.get("domain", "").lower() == domain.lower()]
        if cred_type:
            results = [c for c in results if c.get("cred_type", "").lower() == cred_type.lower()]
        return results

    async def health_check(self) -> dict:
        return {
            "status": "healthy",
            "version": "0.1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


# =============================================================================
# Schema Validation Tests
# =============================================================================


class TestHostSchema:
    """Tests for HostSchema validation."""

    def test_valid_host(self):
        host = HostSchema(ip="10.10.10.1", hostname="DC01", os="Windows Server 2022")
        assert host.ip == "10.10.10.1"
        assert host.hostname == "DC01"

    def test_host_minimal(self):
        host = HostSchema(ip="10.10.10.1")
        assert host.ip == "10.10.10.1"
        assert host.hostname is None
        assert host.is_domain_controller is False

    def test_host_with_dc_flag(self):
        host = HostSchema(ip="10.10.10.1", is_domain_controller=True)
        assert host.is_domain_controller is True


class TestServiceSchema:
    """Tests for ServiceSchema validation."""

    def test_valid_service(self):
        svc = ServiceSchema(host_id=1, port=445, protocol="tcp", name="SMB")
        assert svc.port == 445

    def test_invalid_port_too_low(self):
        with pytest.raises(ValidationError):
            ServiceSchema(host_id=1, port=0)

    def test_invalid_port_too_high(self):
        with pytest.raises(ValidationError):
            ServiceSchema(host_id=1, port=99999)

    def test_default_protocol(self):
        svc = ServiceSchema(host_id=1, port=445)
        assert svc.protocol == "tcp"


class TestCredentialSchema:
    """Tests for CredentialSchema validation."""

    def test_valid_credential(self):
        cred = CredentialSchema(
            cred_type="plaintext", username="admin", value="pass", domain="CORP"
        )
        assert cred.cred_type == "plaintext"

    def test_valid_ntlm_hash(self):
        cred = CredentialSchema(
            cred_type="ntlm_hash", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        assert cred.cred_type == "ntlm_hash"

    def test_invalid_cred_type(self):
        with pytest.raises(ValidationError, match="Invalid credential type"):
            CredentialSchema(
                cred_type="invalid_type", username="admin", value="pass"
            )

    def test_all_valid_cred_types(self):
        valid_types = [
            "plaintext", "ntlm_hash", "kerberos_tgt", "kerberos_tgs",
            "net_ntlmv1", "net_ntlmv2", "certificate", "ssh_key",
            "aes128_key", "aes256_key", "dpapi_masterkey",
        ]
        for ctype in valid_types:
            cred = CredentialSchema(cred_type=ctype, username="u", value="v")
            assert cred.cred_type == ctype

    def test_cred_type_normalised_to_lower(self):
        cred = CredentialSchema(
            cred_type="PLAINTEXT", username="admin", value="pass"
        )
        assert cred.cred_type == "plaintext"


class TestFindingSchema:
    """Tests for FindingSchema validation."""

    def test_valid_finding(self):
        finding = FindingSchema(
            title="Test Finding", severity="high",
            description="A test finding", mitre_techniques=["T1548"],
        )
        assert finding.severity == "high"

    def test_invalid_severity(self):
        with pytest.raises(ValidationError, match="Invalid severity"):
            FindingSchema(title="Test", severity="extreme")

    def test_severity_normalised(self):
        finding = FindingSchema(title="Test", severity="CRITICAL")
        assert finding.severity == "critical"

    def test_empty_title_rejected(self):
        with pytest.raises(ValidationError):
            FindingSchema(title="", severity="high")

    def test_all_valid_severities(self):
        for sev in ("critical", "high", "medium", "low", "info"):
            finding = FindingSchema(title="Test", severity=sev)
            assert finding.severity == sev


class TestModuleRunSchema:
    """Tests for ModuleRunSchema validation."""

    def test_valid_module_run(self):
        run = ModuleRunSchema(
            module_name="escalate/potato/godpotato",
            session_id=1,
            options={"RHOST": "10.10.10.5"},
        )
        assert run.module_name == "escalate/potato/godpotato"
        assert run.options["RHOST"] == "10.10.10.5"

    def test_module_run_default_options(self):
        run = ModuleRunSchema(module_name="recon/enum", session_id=1)
        assert run.options == {}


class TestPaginatedResponse:
    """Tests for PaginatedResponse."""

    def test_paginated_response(self):
        resp = PaginatedResponse(
            items=[{"id": 1}, {"id": 2}], total=10, offset=0, limit=50
        )
        assert len(resp.items) == 2
        assert resp.total == 10


# =============================================================================
# API Key Tests
# =============================================================================


class TestAPIKeyManager:
    """Tests for API key generation and validation."""

    @pytest.fixture
    def key_manager(self):
        return MockAPIKeyManager()

    def test_generate_key(self, key_manager):
        raw_key, info = key_manager.generate_key("test-key")
        assert raw_key.startswith("wxp_")
        assert len(raw_key) > 32
        assert info.name == "test-key"
        assert info.active is True

    def test_generate_key_with_permissions(self, key_manager):
        raw_key, info = key_manager.generate_key(
            "admin-key", permissions=["read", "write", "admin"]
        )
        assert "admin" in info.permissions

    def test_validate_key_success(self, key_manager):
        raw_key, _ = key_manager.generate_key("test-key")
        info = key_manager.validate_key(raw_key)
        assert info is not None
        assert info.name == "test-key"

    def test_validate_key_failure(self, key_manager):
        key_manager.generate_key("test-key")
        info = key_manager.validate_key("wxp_invalid_key")
        assert info is None

    def test_revoke_key(self, key_manager):
        raw_key, info = key_manager.generate_key("revoke-me")
        result = key_manager.revoke_key(info.key_id)
        assert result is True

        # Should no longer validate
        validated = key_manager.validate_key(raw_key)
        assert validated is None

    def test_revoke_nonexistent_key(self, key_manager):
        result = key_manager.revoke_key("nonexistent")
        assert result is False

    def test_list_keys(self, key_manager):
        key_manager.generate_key("key-1")
        key_manager.generate_key("key-2")
        _, info3 = key_manager.generate_key("key-3")
        key_manager.revoke_key(info3.key_id)

        active = key_manager.list_keys()
        assert len(active) == 2

    def test_multiple_keys_independent(self, key_manager):
        raw1, _ = key_manager.generate_key("key-1")
        raw2, _ = key_manager.generate_key("key-2")

        assert key_manager.validate_key(raw1) is not None
        assert key_manager.validate_key(raw2) is not None
        assert raw1 != raw2


# =============================================================================
# Route Handler Tests
# =============================================================================


class TestAPIHandlers:
    """Tests for mock API route handlers."""

    @pytest.fixture
    def handlers(self):
        h = MockAPIHandlers()
        h.hosts = [
            {"id": 1, "ip": "10.10.10.1", "hostname": "DC01"},
            {"id": 2, "ip": "10.10.10.5", "hostname": "WEB01"},
            {"id": 3, "ip": "10.10.10.10", "hostname": "WS01"},
        ]
        h.credentials = [
            {"id": 1, "cred_type": "plaintext", "domain": "CORP", "username": "admin"},
            {"id": 2, "cred_type": "ntlm_hash", "domain": "CORP", "username": "svc_sql"},
            {"id": 3, "cred_type": "plaintext", "domain": "OTHER", "username": "user"},
        ]
        return h

    async def test_list_hosts(self, handlers):
        result = await handlers.list_hosts()
        assert result["total"] == 3
        assert len(result["items"]) == 3

    async def test_list_hosts_with_pagination(self, handlers):
        result = await handlers.list_hosts(offset=1, limit=1)
        assert len(result["items"]) == 1
        assert result["items"][0]["hostname"] == "WEB01"

    async def test_get_host_found(self, handlers):
        host = await handlers.get_host(1)
        assert host is not None
        assert host["hostname"] == "DC01"

    async def test_get_host_not_found(self, handlers):
        host = await handlers.get_host(999)
        assert host is None

    async def test_create_host(self, handlers):
        host = await handlers.create_host({
            "ip": "10.10.10.20", "hostname": "NEW01",
        })
        assert host["id"] == 4
        assert host["ip"] == "10.10.10.20"
        assert len(handlers.hosts) == 4

    async def test_create_finding(self, handlers):
        finding = await handlers.create_finding({
            "title": "Test Finding", "severity": "high",
        })
        assert finding["id"] == 1
        assert finding["title"] == "Test Finding"

    async def test_search_credentials_by_domain(self, handlers):
        results = await handlers.search_credentials(domain="CORP")
        assert len(results) == 2

    async def test_search_credentials_by_type(self, handlers):
        results = await handlers.search_credentials(cred_type="plaintext")
        assert len(results) == 2

    async def test_search_credentials_combined(self, handlers):
        results = await handlers.search_credentials(domain="CORP", cred_type="plaintext")
        assert len(results) == 1
        assert results[0]["username"] == "admin"

    async def test_health_check(self, handlers):
        result = await handlers.health_check()
        assert result["status"] == "healthy"
        assert result["version"] == "0.1.0"
        assert "timestamp" in result
