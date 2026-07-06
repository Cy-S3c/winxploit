"""Unit tests for winxploit.core components.

Tests cover:
- EventBus: subscribe, publish, wildcard matching, unsubscribe, history
- Config: load, get, set, dot-notation, save, reset
- ModuleResult: ok(), failure(), artifacts, serialisation
- Exception hierarchy: inheritance, attributes, string formatting
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
import yaml

from winxploit.core.event_bus import Event, EventBus
from winxploit.core.config import Config, DEFAULT_CONFIG
from winxploit.core.module_result import (
    Artifact,
    ArtifactAction,
    ArtifactType,
    CheckResult,
    CleanupStatus,
    CredentialInfo,
    ModuleResult,
    SessionInfo,
)
from winxploit.core.exceptions import (
    AuthenticationError,
    ConfigError,
    ConnectionError as WinxploitConnectionError,
    CredentialError,
    DatabaseError,
    ModuleError,
    ModuleExecutionError,
    ModuleLoadError,
    ModuleValidationError,
    SessionError,
    SessionNotFoundError,
    TransportError,
    WinxploitError,
    WorkspaceError,
)


# =============================================================================
# EventBus Tests
# =============================================================================


class TestEvent:
    """Tests for the Event dataclass."""

    def test_event_creation(self):
        event = Event(name="test.event", data={"key": "value"})
        assert event.name == "test.event"
        assert event.data == {"key": "value"}
        assert event.event_id  # non-empty
        assert isinstance(event.timestamp, datetime)
        assert event.source == ""

    def test_event_with_source(self):
        event = Event(name="module.started", data={}, source="my_module")
        assert event.source == "my_module"

    def test_event_to_dict(self):
        event = Event(name="test.event", data={"k": 1}, source="src")
        d = event.to_dict()
        assert d["name"] == "test.event"
        assert d["data"] == {"k": 1}
        assert d["source"] == "src"
        assert "timestamp" in d
        assert "event_id" in d

    def test_event_from_dict(self):
        original = Event(name="test.roundtrip", data={"x": 42}, source="test")
        d = original.to_dict()
        restored = Event.from_dict(d)
        assert restored.name == original.name
        assert restored.data == original.data
        assert restored.source == original.source
        assert restored.event_id == original.event_id

    def test_event_from_dict_minimal(self):
        restored = Event.from_dict({"name": "minimal"})
        assert restored.name == "minimal"
        assert restored.data == {}
        assert restored.source == ""


class TestEventBus:
    """Tests for the EventBus pub/sub system."""

    @pytest.fixture
    def bus(self):
        return EventBus()

    async def test_subscribe_and_publish(self, bus):
        received = []

        async def handler(event: Event):
            received.append(event)

        bus.subscribe("test.event", handler)
        await bus.publish("test.event", data={"msg": "hello"})

        assert len(received) == 1
        assert received[0].name == "test.event"
        assert received[0].data == {"msg": "hello"}

    async def test_multiple_subscribers(self, bus):
        counts = {"a": 0, "b": 0}

        async def handler_a(event: Event):
            counts["a"] += 1

        async def handler_b(event: Event):
            counts["b"] += 1

        bus.subscribe("test.event", handler_a)
        bus.subscribe("test.event", handler_b)
        await bus.publish("test.event")

        assert counts["a"] == 1
        assert counts["b"] == 1

    async def test_wildcard_matching(self, bus):
        received = []

        async def handler(event: Event):
            received.append(event.name)

        bus.subscribe("module.*", handler)
        await bus.publish("module.started", data={"name": "test"})
        await bus.publish("module.completed", data={"name": "test"})
        await bus.publish("credential.found", data={})

        assert len(received) == 2
        assert "module.started" in received
        assert "module.completed" in received

    async def test_star_wildcard_receives_all(self, bus):
        received = []

        async def handler(event: Event):
            received.append(event.name)

        bus.subscribe("*", handler)
        await bus.publish("module.started")
        await bus.publish("credential.found")
        await bus.publish("session.opened")

        assert len(received) == 3

    async def test_unsubscribe(self, bus):
        received = []

        async def handler(event: Event):
            received.append(event)

        sub_id = bus.subscribe("test.event", handler)
        await bus.publish("test.event")
        assert len(received) == 1

        result = bus.unsubscribe(sub_id)
        assert result is True

        await bus.publish("test.event")
        assert len(received) == 1  # no new events

    async def test_unsubscribe_nonexistent(self, bus):
        result = bus.unsubscribe("nonexistent-id")
        assert result is False

    async def test_unsubscribe_all(self, bus):
        async def handler(event: Event):
            pass

        bus.subscribe("a.*", handler)
        bus.subscribe("b.*", handler)
        bus.subscribe("a.*", handler)

        count = bus.unsubscribe_all("a.*")
        assert count == 2
        assert bus.subscription_count == 1

    async def test_unsubscribe_all_no_filter(self, bus):
        async def handler(event: Event):
            pass

        bus.subscribe("a", handler)
        bus.subscribe("b", handler)

        count = bus.unsubscribe_all()
        assert count == 2
        assert bus.subscription_count == 0

    async def test_publish_returns_event(self, bus):
        event = await bus.publish("test.event", data={"k": "v"}, source="src")
        assert isinstance(event, Event)
        assert event.name == "test.event"
        assert event.data == {"k": "v"}
        assert event.source == "src"

    async def test_event_history(self, bus):
        await bus.publish("event.one")
        await bus.publish("event.two")
        await bus.publish("event.three")

        history = bus.get_history()
        assert len(history) == 3
        # Newest first
        assert history[0].name == "event.three"
        assert history[2].name == "event.one"

    async def test_event_history_with_pattern(self, bus):
        await bus.publish("module.started")
        await bus.publish("credential.found")
        await bus.publish("module.completed")

        history = bus.get_history(pattern="module.*")
        assert len(history) == 2

    async def test_event_history_limit(self, bus):
        for i in range(10):
            await bus.publish(f"event.{i}")

        history = bus.get_history(limit=3)
        assert len(history) == 3

    async def test_history_ring_buffer(self):
        bus = EventBus(history_limit=3)
        for i in range(5):
            await bus.publish(f"event.{i}")

        history = bus.get_history()
        assert len(history) == 3
        assert history[0].name == "event.4"
        assert history[2].name == "event.2"

    async def test_clear_history(self, bus):
        await bus.publish("event.one")
        await bus.publish("event.two")

        count = bus.clear_history()
        assert count == 2
        assert bus.get_history() == []

    async def test_subscription_count(self, bus):
        async def handler(event: Event):
            pass

        assert bus.subscription_count == 0
        bus.subscribe("a", handler)
        assert bus.subscription_count == 1
        bus.subscribe("b", handler)
        assert bus.subscription_count == 2

    async def test_subscriptions_for(self, bus):
        async def handler(event: Event):
            pass

        bus.subscribe("module.*", handler)
        bus.subscribe("credential.found", handler)

        subs = bus.subscriptions_for("module.started")
        assert len(subs) == 1

        subs = bus.subscriptions_for("credential.found")
        assert len(subs) == 1

    async def test_handler_exception_does_not_crash(self, bus):
        async def bad_handler(event: Event):
            raise RuntimeError("intentional error")

        async def good_handler(event: Event):
            pass

        bus.subscribe("test.event", bad_handler)
        bus.subscribe("test.event", good_handler)

        # Should not raise
        event = await bus.publish("test.event")
        assert event.name == "test.event"

    async def test_well_known_event_names(self):
        assert EventBus.MODULE_STARTED == "module.started"
        assert EventBus.CREDENTIAL_FOUND == "credential.found"
        assert EventBus.SESSION_OPENED == "session.opened"
        assert EventBus.OPSEC_WARNING == "opsec.warning"

    async def test_disabled_history(self):
        bus = EventBus(history_limit=0)
        await bus.publish("test.event")
        assert bus.get_history() == []

    async def test_publish_event_directly(self, bus):
        event = Event(name="direct.publish", data={"direct": True})
        returned = await bus.publish_event(event)
        assert returned is event
        history = bus.get_history()
        assert len(history) == 1
        assert history[0].data == {"direct": True}


# =============================================================================
# Config Tests
# =============================================================================


class TestConfig:
    """Tests for the Config manager."""

    def test_default_values(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        assert cfg.get("general.default_workspace") == "default"
        assert cfg.get("opsec.profile") == "balanced"
        assert cfg.get("database.backend") == "sqlite"
        assert cfg.get("transport.timeout") == 30

    def test_get_nonexistent_key_returns_default(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        assert cfg.get("nonexistent.key") is None
        assert cfg.get("nonexistent.key", "fallback") == "fallback"

    def test_set_and_get(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        cfg.set("opsec.profile", "stealth")
        assert cfg.get("opsec.profile") == "stealth"

    def test_set_creates_intermediate_dicts(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        cfg.set("custom.section.deep.key", "value")
        assert cfg.get("custom.section.deep.key") == "value"

    def test_dot_notation_nested(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        assert cfg.get("console.history_size") == 10_000
        assert cfg.get("logging.level") == "INFO"

    def test_delete_key(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        assert cfg.get("transport.proxy") is None
        cfg.set("transport.proxy", "socks5://localhost:1080")
        assert cfg.get("transport.proxy") == "socks5://localhost:1080"
        result = cfg.delete("transport.proxy")
        assert result is True
        assert cfg.get("transport.proxy") is None

    def test_delete_nonexistent_key(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        result = cfg.delete("nonexistent.key")
        assert result is False

    def test_section(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        opsec = cfg.section("opsec")
        assert isinstance(opsec, dict)
        assert "profile" in opsec
        assert opsec["profile"] == "balanced"

    def test_section_nonexistent(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        result = cfg.section("nonexistent")
        assert result == {}

    def test_reset_all(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        cfg.set("opsec.profile", "stealth")
        cfg.reset()
        assert cfg.get("opsec.profile") == "balanced"

    def test_reset_single_key(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        cfg.set("transport.timeout", 999)
        cfg.reset("transport.timeout")
        assert cfg.get("transport.timeout") == 30

    def test_contains(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        assert "opsec.profile" in cfg
        assert "nonexistent.key" not in cfg

    def test_as_dict(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        cfg.load()
        d = cfg.as_dict()
        assert isinstance(d, dict)
        assert "general" in d
        assert "opsec" in d

    def test_save_and_reload(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        cfg = Config(config_path=config_file)
        cfg.load()
        cfg.set("opsec.profile", "stealth")
        cfg.save()

        assert config_file.exists()

        cfg2 = Config(config_path=config_file)
        cfg2.load()
        assert cfg2.get("opsec.profile") == "stealth"

    def test_load_with_yaml_file(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text(
            yaml.dump({"opsec": {"profile": "loud"}, "transport": {"timeout": 60}}),
            encoding="utf-8",
        )
        cfg = Config(config_path=config_file)
        cfg.load()
        assert cfg.get("opsec.profile") == "loud"
        assert cfg.get("transport.timeout") == 60
        # Defaults for non-overridden keys should still be present
        assert cfg.get("general.default_workspace") == "default"

    def test_load_invalid_yaml_raises_config_error(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text("{{invalid: yaml: [}", encoding="utf-8")
        cfg = Config(config_path=config_file)
        with pytest.raises(ConfigError):
            cfg.load()

    def test_ensure_loaded_auto_loads(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        # ensure_loaded should trigger load without explicit load() call
        val = cfg.get("general.default_workspace")
        assert val == "default"

    def test_repr(self, tmp_path):
        cfg = Config(config_path=tmp_path / "config.yaml")
        r = repr(cfg)
        assert "Config" in r
        assert "loaded=" in r


# =============================================================================
# ModuleResult Tests
# =============================================================================


class TestArtifact:
    """Tests for the Artifact dataclass."""

    def test_artifact_creation(self):
        art = Artifact(
            artifact_type=ArtifactType.FILE,
            path="C:\\Windows\\Temp\\payload.exe",
            action=ArtifactAction.UPLOADED,
            cleanup_command="del C:\\Windows\\Temp\\payload.exe",
            description="Uploaded exploit binary",
        )
        assert art.artifact_type == ArtifactType.FILE
        assert art.path == "C:\\Windows\\Temp\\payload.exe"
        assert art.cleanup_status == CleanupStatus.PENDING

    def test_artifact_to_dict(self):
        art = Artifact(
            artifact_type=ArtifactType.SERVICE,
            path="WinxploitSvc",
            action=ArtifactAction.CREATED,
        )
        d = art.to_dict()
        assert d["artifact_type"] == "service"
        assert d["path"] == "WinxploitSvc"
        assert d["action"] == "created"
        assert d["cleanup_status"] == "pending"

    def test_artifact_from_dict(self):
        d = {
            "artifact_type": "file",
            "path": "/tmp/test",
            "action": "created",
            "cleanup_command": "rm /tmp/test",
            "cleanup_status": "pending",
            "description": "test file",
        }
        art = Artifact.from_dict(d)
        assert art.path == "/tmp/test"
        assert art.cleanup_command == "rm /tmp/test"


class TestCheckResult:
    """Tests for the CheckResult dataclass."""

    def test_not_vulnerable(self):
        result = CheckResult.not_vulnerable("Target is patched")
        assert result.vulnerable is False
        assert result.confidence == 1.0
        assert result.details == "Target is patched"

    def test_likely_vulnerable(self):
        result = CheckResult.likely_vulnerable(0.8, "Missing patch KB12345")
        assert result.vulnerable is True
        assert result.confidence == 0.8
        assert result.details == "Missing patch KB12345"

    def test_invalid_confidence_raises(self):
        with pytest.raises(ValueError, match="confidence must be between"):
            CheckResult(vulnerable=True, confidence=1.5)

    def test_check_result_to_dict(self):
        result = CheckResult(
            vulnerable=True, confidence=0.9, details="Exploitable", requirements=["SeImpersonatePrivilege"]
        )
        d = result.to_dict()
        assert d["vulnerable"] is True
        assert d["confidence"] == 0.9
        assert "SeImpersonatePrivilege" in d["requirements"]

    def test_check_result_from_dict(self):
        d = {"vulnerable": False, "confidence": 1.0, "details": "safe"}
        result = CheckResult.from_dict(d)
        assert result.vulnerable is False


class TestModuleResult:
    """Tests for the ModuleResult dataclass."""

    def test_ok_factory(self):
        result = ModuleResult.ok(output="Exploit succeeded")
        assert result.success is True
        assert result.output == "Exploit succeeded"
        assert result.error == ""

    def test_failure_factory(self):
        result = ModuleResult.failure("Access denied", output="Tried to run exploit")
        assert result.success is False
        assert result.error == "Access denied"
        assert result.output == "Tried to run exploit"

    def test_ok_with_credentials(self):
        cred = CredentialInfo(
            cred_type="ntlm_hash",
            domain="CORP",
            username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            source="lsass",
        )
        result = ModuleResult.ok(
            output="Credentials harvested",
            credentials_found=[cred],
        )
        assert len(result.credentials_found) == 1
        assert result.credentials_found[0].username == "admin"

    def test_ok_with_artifacts(self):
        artifact = Artifact(
            artifact_type=ArtifactType.FILE,
            path="C:\\Windows\\Temp\\test.exe",
            action=ArtifactAction.UPLOADED,
        )
        result = ModuleResult.ok(
            output="Uploaded binary",
            artifacts_created=[artifact],
            mitre_techniques_used=["T1569.002"],
        )
        assert len(result.artifacts_created) == 1
        assert "T1569.002" in result.mitre_techniques_used

    def test_ok_with_sessions(self):
        session = SessionInfo(
            session_id=1,
            host="10.10.10.5",
            transport="smb",
            user_context="CORP\\admin",
            integrity_level="High",
        )
        result = ModuleResult.ok(sessions_opened=[session])
        assert len(result.sessions_opened) == 1
        assert result.sessions_opened[0].host == "10.10.10.5"

    def test_duration_seconds(self):
        from datetime import timedelta

        start = datetime.now(timezone.utc)
        end = start + timedelta(seconds=5)
        result = ModuleResult(success=True, start_time=start, end_time=end)
        assert result.duration_seconds == pytest.approx(5.0)

    def test_to_dict(self):
        result = ModuleResult.ok(
            output="test",
            structured_data={"key": "value"},
            mitre_techniques_used=["T1548"],
            next_recommended=["escalate/uac/bypass"],
        )
        d = result.to_dict()
        assert d["success"] is True
        assert d["output"] == "test"
        assert d["structured_data"] == {"key": "value"}
        assert "T1548" in d["mitre_techniques_used"]
        assert "duration_seconds" in d

    def test_to_json(self):
        result = ModuleResult.ok(output="hello")
        j = result.to_json()
        parsed = json.loads(j)
        assert parsed["success"] is True
        assert parsed["output"] == "hello"

    def test_from_dict_roundtrip(self):
        original = ModuleResult.ok(
            output="test",
            structured_data={"nested": {"key": True}},
            mitre_techniques_used=["T1055"],
        )
        d = original.to_dict()
        restored = ModuleResult.from_dict(d)
        assert restored.success == original.success
        assert restored.output == original.output
        assert restored.structured_data == original.structured_data
        assert restored.mitre_techniques_used == original.mitre_techniques_used

    def test_credential_info_to_dict(self):
        info = CredentialInfo(
            cred_type="plaintext", domain="CORP", username="user", value="pass", source="lsass"
        )
        d = info.to_dict()
        assert d["cred_type"] == "plaintext"
        assert d["domain"] == "CORP"

    def test_session_info_to_dict(self):
        info = SessionInfo(
            session_id=1, host="10.0.0.1", transport="winrm", user_context="CORP\\admin"
        )
        d = info.to_dict()
        assert d["session_id"] == 1
        assert d["integrity_level"] == "Medium"


# =============================================================================
# Exception Hierarchy Tests
# =============================================================================


class TestExceptions:
    """Tests for the structured exception hierarchy."""

    def test_winxploit_error_base(self):
        err = WinxploitError("something went wrong")
        assert str(err) == "something went wrong"
        assert err.message == "something went wrong"
        assert err.details is None

    def test_winxploit_error_with_details(self):
        err = WinxploitError("base error", details="extra info")
        assert "extra info" in str(err)
        assert err.details == "extra info"

    def test_module_error_hierarchy(self):
        assert issubclass(ModuleError, WinxploitError)
        assert issubclass(ModuleLoadError, ModuleError)
        assert issubclass(ModuleExecutionError, ModuleError)
        assert issubclass(ModuleValidationError, ModuleError)

    def test_module_load_error(self):
        err = ModuleLoadError(
            "Cannot find module",
            module_path="escalate/potato/godpotato",
            details="File not found",
        )
        assert err.module_path == "escalate/potato/godpotato"
        assert "Cannot find module" in str(err)

    def test_module_execution_error(self):
        err = ModuleExecutionError(
            "Exploit failed", module_name="escalate/uac/bypass"
        )
        assert err.module_name == "escalate/uac/bypass"

    def test_module_validation_error(self):
        err = ModuleValidationError(
            "Validation failed",
            errors=["RHOST is required", "RPORT must be integer"],
        )
        assert len(err.errors) == 2

    def test_transport_error_hierarchy(self):
        assert issubclass(TransportError, WinxploitError)
        assert issubclass(WinxploitConnectionError, TransportError)
        assert issubclass(AuthenticationError, TransportError)

    def test_connection_error(self):
        err = WinxploitConnectionError(
            "Cannot connect", host="10.10.10.5", port=445
        )
        assert err.host == "10.10.10.5"
        assert err.port == 445

    def test_authentication_error(self):
        err = AuthenticationError(
            "Bad credentials", host="10.10.10.5", username="admin"
        )
        assert err.username == "admin"

    def test_session_error_hierarchy(self):
        assert issubclass(SessionError, WinxploitError)
        assert issubclass(SessionNotFoundError, SessionError)

    def test_session_not_found_error(self):
        err = SessionNotFoundError(session_id=42)
        assert err.session_id == 42

    def test_other_errors(self):
        assert issubclass(CredentialError, WinxploitError)
        assert issubclass(DatabaseError, WinxploitError)
        assert issubclass(ConfigError, WinxploitError)
        assert issubclass(WorkspaceError, WinxploitError)

    def test_catch_all_winxploit_errors(self):
        """All framework exceptions should be catchable via WinxploitError."""
        errors = [
            ModuleLoadError(),
            ModuleExecutionError(),
            ModuleValidationError(),
            WinxploitConnectionError(),
            AuthenticationError(),
            SessionNotFoundError(),
            CredentialError(),
            DatabaseError(),
            ConfigError(),
            WorkspaceError(),
        ]
        for err in errors:
            assert isinstance(err, WinxploitError)

    def test_empty_error_uses_class_name(self):
        err = WinxploitError()
        assert str(err) == "WinxploitError"
