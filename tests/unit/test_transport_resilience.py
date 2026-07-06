"""
tests.unit.test_transport_resilience - Transport Resilience Tests
=================================================================

Validates the CircuitBreaker, ResilientTransport, and safe_run()
implementations.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from winxploit.transport.base import (
    BaseTransport,
    CircuitOpenError,
    CommandResult,
    ConnectionError,
    Credential,
    TimeoutError,
    TransportCapability,
    TransportConfig,
    TransportProtocol,
    TransportState,
)
from winxploit.transport.resilience import (
    CircuitBreaker,
    CircuitState,
    ResilientTransport,
    wrap_resilient,
)


# ---------------------------------------------------------------------------
# Mock transport for testing
# ---------------------------------------------------------------------------


class MockTransport(BaseTransport):
    """Controllable mock transport for testing resilience behaviour."""

    protocol = TransportProtocol.WINRM
    capabilities = frozenset({TransportCapability.EXECUTE_CMD})

    def __init__(self) -> None:
        super().__init__()
        self.connect_count = 0
        self.disconnect_count = 0
        self.execute_count = 0
        self.upload_count = 0
        self.download_count = 0
        self.is_alive_count = 0

        # Control behaviour:
        self.fail_connect: Exception | None = None
        self.fail_execute: Exception | None = None
        self.fail_execute_after: int = 0  # fail after N successes
        self.fail_upload: Exception | None = None
        self.fail_download: Exception | None = None
        self.alive: bool = True

    async def connect(self, config: TransportConfig, credential: Credential) -> bool:
        self.connect_count += 1
        self._config = config
        self._credential = credential
        if self.fail_connect:
            raise self.fail_connect
        self._connected = True
        return True

    async def disconnect(self) -> None:
        self.disconnect_count += 1
        self._connected = False

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        self.execute_count += 1
        if self.fail_execute_after > 0 and self.execute_count <= self.fail_execute_after:
            return CommandResult(stdout=f"ok-{self.execute_count}", return_code=0)
        if self.fail_execute:
            raise self.fail_execute
        return CommandResult(stdout=f"output-{self.execute_count}", return_code=0)

    async def upload(self, local_path: str, remote_path: str) -> bool:
        self.upload_count += 1
        if self.fail_upload:
            raise self.fail_upload
        return True

    async def download(self, remote_path: str, local_path: str) -> bool:
        self.download_count += 1
        if self.fail_download:
            raise self.fail_download
        return True

    async def is_alive(self) -> bool:
        self.is_alive_count += 1
        return self.alive


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _config() -> TransportConfig:
    return TransportConfig(host="10.0.0.1", port=5985, timeout=5, retries=2, retry_delay=0.01)


def _cred() -> Credential:
    return Credential(username="admin", password="P@ss123")


# ---------------------------------------------------------------------------
# CircuitBreaker tests
# ---------------------------------------------------------------------------


class TestCircuitBreaker:
    """Tests for the CircuitBreaker state machine."""

    @pytest.mark.asyncio
    async def test_starts_closed(self) -> None:
        cb = CircuitBreaker(failure_threshold=3, recovery_timeout=0.1)
        assert cb.state is CircuitState.CLOSED

    @pytest.mark.asyncio
    async def test_stays_closed_on_success(self) -> None:
        cb = CircuitBreaker(failure_threshold=3)
        await cb.call_allowed()
        await cb.record_success()
        assert cb.state is CircuitState.CLOSED

    @pytest.mark.asyncio
    async def test_trips_after_threshold(self) -> None:
        cb = CircuitBreaker(failure_threshold=3, recovery_timeout=60.0)
        for _ in range(3):
            await cb.call_allowed()
            await cb.record_failure(Exception("fail"))
        assert cb.state is CircuitState.OPEN

    @pytest.mark.asyncio
    async def test_open_raises_circuit_open_error(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0)
        for _ in range(2):
            await cb.call_allowed()
            await cb.record_failure()
        assert cb.state is CircuitState.OPEN
        with pytest.raises(CircuitOpenError):
            await cb.call_allowed()

    @pytest.mark.asyncio
    async def test_half_open_after_recovery_timeout(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.05)
        for _ in range(2):
            await cb.call_allowed()
            await cb.record_failure()
        assert cb.state is CircuitState.OPEN
        await asyncio.sleep(0.1)
        result = await cb.call_allowed()
        assert result is True
        assert cb.state is CircuitState.HALF_OPEN

    @pytest.mark.asyncio
    async def test_half_open_success_closes(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.05)
        for _ in range(2):
            await cb.call_allowed()
            await cb.record_failure()
        await asyncio.sleep(0.1)
        await cb.call_allowed()  # enters HALF_OPEN
        await cb.record_success()
        assert cb.state is CircuitState.CLOSED

    @pytest.mark.asyncio
    async def test_half_open_failure_reopens(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.05)
        for _ in range(2):
            await cb.call_allowed()
            await cb.record_failure()
        await asyncio.sleep(0.1)
        await cb.call_allowed()  # enters HALF_OPEN
        await cb.record_failure()
        assert cb.state is CircuitState.OPEN

    @pytest.mark.asyncio
    async def test_manual_reset(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0)
        for _ in range(2):
            await cb.call_allowed()
            await cb.record_failure()
        assert cb.state is CircuitState.OPEN
        await cb.reset()
        assert cb.state is CircuitState.CLOSED
        # Should be callable again.
        result = await cb.call_allowed()
        assert result is True

    @pytest.mark.asyncio
    async def test_stats_tracking(self) -> None:
        cb = CircuitBreaker(failure_threshold=5)
        await cb.call_allowed()
        await cb.record_success()
        await cb.call_allowed()
        await cb.record_failure()

        assert cb.stats.total_calls == 2
        assert cb.stats.total_successes == 1
        assert cb.stats.total_failures == 1
        assert cb.stats.consecutive_failures == 1


# ---------------------------------------------------------------------------
# ResilientTransport tests
# ---------------------------------------------------------------------------


class TestResilientTransport:
    """Tests for the ResilientTransport wrapper."""

    @pytest.mark.asyncio
    async def test_connect_success(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=2, backoff_base=0.01, keepalive_interval=0)
        result = await rt.connect(_config(), _cred())
        assert result is True
        assert rt.connected is True
        assert rt.state is TransportState.CONNECTED
        assert mock.connect_count == 1
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_connect_retries_on_transient_failure(self) -> None:
        mock = MockTransport()
        call_count = 0
        original_connect = mock.connect

        async def flaky_connect(config, credential):
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ConnectionError("Network blip")
            return await original_connect(config, credential)

        mock.connect = flaky_connect
        rt = ResilientTransport(mock, max_retries=3, backoff_base=0.01, keepalive_interval=0)
        result = await rt.connect(_config(), _cred())
        assert result is True
        assert call_count == 3
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_execute_success(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=2, backoff_base=0.01, keepalive_interval=0)
        await rt.connect(_config(), _cred())
        result = await rt.execute("whoami")
        assert result.stdout == "output-1"
        assert result.return_code == 0
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_execute_retries_on_connection_error(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=3, backoff_base=0.01, keepalive_interval=0)
        await rt.connect(_config(), _cred())

        # Make execute fail once then succeed.
        call_count = 0
        original_execute = mock.execute

        async def flaky_execute(command, *, timeout=30):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise ConnectionError("Connection lost")
            return CommandResult(stdout="recovered", return_code=0)

        mock.execute = flaky_execute
        result = await rt.execute("whoami")
        assert result.stdout == "recovered"
        assert call_count == 2
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_execute_respects_circuit_breaker(self) -> None:
        mock = MockTransport()
        mock.fail_execute = ConnectionError("dead")
        mock.alive = False
        rt = ResilientTransport(
            mock,
            max_retries=0,          # no retries — 1 failure per call
            backoff_base=0.01,
            circuit_failure_threshold=3,
            circuit_recovery_timeout=60.0,
            keepalive_interval=0,
        )
        await rt.connect(_config(), _cred())

        # Each call records exactly 1 failure. After 3 calls the circuit trips.
        for _ in range(3):
            with pytest.raises(ConnectionError):
                await rt.execute("whoami")

        # Circuit is now OPEN — fast-fail with CircuitOpenError.
        with pytest.raises(CircuitOpenError):
            await rt.execute("whoami")

        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_upload_with_retry(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=2, backoff_base=0.01, keepalive_interval=0)
        await rt.connect(_config(), _cred())

        call_count = 0
        original_upload = mock.upload

        async def flaky_upload(local, remote):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise ConnectionError("Upload interrupted")
            return True

        mock.upload = flaky_upload
        result = await rt.upload("/tmp/payload.exe", "C:\\Windows\\Temp\\payload.exe")
        assert result is True
        assert call_count == 2
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_resilience_stats(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=1, backoff_base=0.01, keepalive_interval=0)
        await rt.connect(_config(), _cred())

        stats = rt.resilience_stats
        assert stats["state"] == "connected"
        assert stats["circuit_state"] == "closed"
        assert isinstance(stats["total_retries"], int)
        assert isinstance(stats["total_reconnects"], int)
        await rt.disconnect()

    @pytest.mark.asyncio
    async def test_disconnect_stops_keepalive(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, max_retries=1, backoff_base=0.01, keepalive_interval=0.05)
        await rt.connect(_config(), _cred())
        # There should be a keepalive task running.
        assert rt._keepalive_task is not None
        await rt.disconnect()
        assert rt._keepalive_task is None

    @pytest.mark.asyncio
    async def test_protocol_and_capabilities_proxy(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, keepalive_interval=0)
        assert rt.protocol is TransportProtocol.WINRM
        assert TransportCapability.EXECUTE_CMD in rt.capabilities

    @pytest.mark.asyncio
    async def test_repr(self) -> None:
        mock = MockTransport()
        rt = ResilientTransport(mock, keepalive_interval=0)
        r = repr(rt)
        assert "ResilientTransport" in r
        assert "MockTransport" in r


# ---------------------------------------------------------------------------
# wrap_resilient() factory tests
# ---------------------------------------------------------------------------


class TestWrapResilient:
    """Tests for the convenience factory function."""

    def test_basic_wrapping(self) -> None:
        mock = MockTransport()
        rt = wrap_resilient(mock, keepalive_interval=0)
        assert isinstance(rt, ResilientTransport)
        assert rt.inner is mock

    def test_reads_config_retries(self) -> None:
        mock = MockTransport()
        config = TransportConfig(host="10.0.0.1", retries=5, retry_delay=3.0)
        rt = wrap_resilient(mock, config, keepalive_interval=0)
        assert rt._max_retries == 5
        assert rt._backoff_base == 3.0

    def test_override_max_retries(self) -> None:
        mock = MockTransport()
        config = TransportConfig(host="10.0.0.1", retries=5)
        rt = wrap_resilient(mock, config, max_retries=10, keepalive_interval=0)
        assert rt._max_retries == 10


# ---------------------------------------------------------------------------
# TransportState enum tests
# ---------------------------------------------------------------------------


class TestTransportState:
    """Tests for the TransportState enum."""

    def test_all_states_exist(self) -> None:
        states = [s.value for s in TransportState]
        assert "disconnected" in states
        assert "connecting" in states
        assert "connected" in states
        assert "reconnecting" in states
        assert "dead" in states

    def test_circuit_open_error_is_transport_error(self) -> None:
        from winxploit.transport.base import TransportError
        err = CircuitOpenError("test")
        assert isinstance(err, TransportError)


# ---------------------------------------------------------------------------
# safe_run() tests
# ---------------------------------------------------------------------------


class TestSafeRun:
    """Tests for BaseModule.safe_run() guaranteed-cleanup wrapper."""

    @pytest.mark.asyncio
    async def test_safe_run_normal_success(self) -> None:
        from winxploit.core.module_base import BaseModule, OptionType
        from winxploit.core.module_result import CheckResult, ModuleResult

        class SuccessModule(BaseModule):
            name = "test/success"
            description = "Always succeeds"

            async def check(self, session):
                return CheckResult(vulnerable=False)

            async def run(self, session):
                return ModuleResult.ok("done")

        mod = SuccessModule()
        result = await mod.safe_run(None)
        assert result.success is True
        assert "done" in result.output

    @pytest.mark.asyncio
    async def test_safe_run_calls_cleanup_on_crash(self) -> None:
        from winxploit.core.module_base import BaseModule
        from winxploit.core.module_result import CheckResult, ModuleResult

        cleanup_called = False

        class CrashModule(BaseModule):
            name = "test/crash"
            description = "Crashes during run"
            cleanup_supported = True

            async def check(self, session):
                return CheckResult(vulnerable=True)

            async def run(self, session):
                raise RuntimeError("Unexpected crash!")

            async def cleanup(self, session):
                nonlocal cleanup_called
                cleanup_called = True
                return True

        mod = CrashModule()
        result = await mod.safe_run(None)
        assert result.success is False
        assert "RuntimeError" in result.error
        assert cleanup_called is True

    @pytest.mark.asyncio
    async def test_safe_run_no_cleanup_when_not_supported(self) -> None:
        from winxploit.core.module_base import BaseModule
        from winxploit.core.module_result import CheckResult, ModuleResult

        cleanup_called = False

        class NocleanupModule(BaseModule):
            name = "test/nocleanup"
            description = "Crashes, no cleanup"
            cleanup_supported = False

            async def check(self, session):
                return CheckResult(vulnerable=True)

            async def run(self, session):
                raise ValueError("Something went wrong")

            async def cleanup(self, session):
                nonlocal cleanup_called
                cleanup_called = True
                return True

        mod = NocleanupModule()
        result = await mod.safe_run(None)
        assert result.success is False
        assert cleanup_called is False

    @pytest.mark.asyncio
    async def test_safe_run_handles_cleanup_failure(self) -> None:
        from winxploit.core.module_base import BaseModule
        from winxploit.core.module_result import CheckResult, ModuleResult

        class DoubleCrashModule(BaseModule):
            name = "test/doublecrash"
            description = "Both run and cleanup crash"
            cleanup_supported = True

            async def check(self, session):
                return CheckResult(vulnerable=True)

            async def run(self, session):
                raise RuntimeError("Run crashed")

            async def cleanup(self, session):
                raise RuntimeError("Cleanup also crashed")

        mod = DoubleCrashModule()
        # Should not raise — returns failure result.
        result = await mod.safe_run(None)
        assert result.success is False
