"""Comprehensive unit tests for WebSocket, gRPC, and OWASP API Top 10 MCP tools.

80+ tests covering all 22 tools: input validation, tool execution,
result structure, error handling, and edge cases.
"""

from __future__ import annotations

import asyncio
import json
import sys
import os
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# Ensure src is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from dark_hemorrhage.mcp.registry import ToolRegistry, registry
from dark_hemorrhage.sandbox.docker import DockerSandbox, SandboxResult

# -------------------------------------------------------------------------
# Import all tool modules to register tools
# -------------------------------------------------------------------------
from dark_hemorrhage.mcp.tools import websocket, grpc, owasp_api


# =========================================================================
# Helpers
# =========================================================================

def _make_sandbox_result(
    stdout: str = "",
    stderr: str = "",
    exit_code: int = 0,
    timed_out: bool = False,
) -> SandboxResult:
    return SandboxResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
    )


def _patch_sandbox(return_value: Optional[SandboxResult] = None):
    """Patch DockerSandbox.execute with a default empty-success result."""
    rv = return_value or _make_sandbox_result()
    return patch.object(DockerSandbox, "execute", new_callable=AsyncMock, return_value=rv)


# =========================================================================
# PART 1 — Registry tests
# =========================================================================


class TestToolRegistry:
    """Tests for the MCP tool registry itself."""

    def test_all_22_tools_registered(self):
        assert len(registry) == 22

    def test_ws_tools_registered(self):
        ws_tools = [
            "ws_connect_test", "ws_message_fuzz", "ws_injection",
            "ws_cross_site_hijack", "ws_rate_limit", "ws_auth_bypass",
        ]
        for name in ws_tools:
            assert name in registry, f"{name} not registered"

    def test_grpc_tools_registered(self):
        grpc_tools = [
            "grpc_reflection", "grpc_method_fuzz", "grpc_auth_test",
            "grpc_stream_abuse", "grpc_proto_tampering", "grpc_interceptor_bypass",
        ]
        for name in grpc_tools:
            assert name in registry, f"{name} not registered"

    def test_owasp_tools_registered(self):
        owasp_tools = [
            "api_bola_test", "api_broken_auth_test", "api_bopla_test",
            "api_resource_consumption_test", "api_bfla_test", "api_ssrf_test",
            "api_security_misconfig_test", "api_inventory_test",
            "api_asset_management_test", "api_logging_test",
        ]
        for name in owasp_tools:
            assert name in registry, f"{name} not registered"

    def test_tool_definition_has_description(self):
        for td in registry.list_tools():
            assert td.description, f"Tool {td.name} has no description"

    def test_tool_definition_has_timeout(self):
        for td in registry.list_tools():
            assert td.timeout > 0, f"Tool {td.name} has non-positive timeout"

    def test_registry_get_returns_none_for_missing(self):
        assert registry.get("nonexistent_tool") is None

    def test_registry_list_tools_returns_list(self):
        tools = registry.list_tools()
        assert isinstance(tools, list)
        assert len(tools) == 22

    def test_sync_function_rejected(self):
        r = ToolRegistry()
        with pytest.raises(TypeError, match="async function"):
            @r.tool(name="bad_sync", description="sync")
            def not_async():
                pass


# =========================================================================
# PART 2 — Pydantic validation tests
# =========================================================================


class TestWebSocketValidation:
    """Input validation for WebSocket tool models."""

    def test_ws_connect_valid(self):
        inp = websocket.WsConnectInput(target_url="ws://example.com/ws")
        assert inp.target_url == "ws://example.com/ws"

    def test_ws_connect_wss_valid(self):
        inp = websocket.WsConnectInput(target_url="wss://example.com/ws")
        assert inp.target_url.startswith("wss://")

    def test_ws_connect_invalid_scheme(self):
        with pytest.raises(Exception):
            websocket.WsConnectInput(target_url="http://example.com/ws")

    def test_ws_connect_no_host(self):
        with pytest.raises(Exception):
            websocket.WsConnectInput(target_url="ws://")

    def test_ws_injection_valid_types(self):
        inp = websocket.WsInjectionInput(
            target_url="ws://x.com/ws",
            injection_types=["xss", "sqli"],
        )
        assert len(inp.injection_types) == 2

    def test_ws_injection_invalid_type(self):
        with pytest.raises(Exception):
            websocket.WsInjectionInput(
                target_url="ws://x.com/ws",
                injection_types=["xss", "invalid_type"],
            )

    def test_ws_rate_limit_bounds(self):
        with pytest.raises(Exception):
            websocket.WsRateLimitInput(
                target_url="ws://x.com/ws",
                messages_per_second=0,  # min is 1
            )

    def test_ws_fuzz_num_cases_upper_bound(self):
        inp = websocket.WsMessageFuzzInput(
            target_url="ws://x.com/ws",
            num_cases=10000,
        )
        assert inp.num_cases == 10000


class TestGrpcValidation:
    """Input validation for gRPC tool models."""

    def test_grpc_target_valid(self):
        inp = grpc.GrpcTargetInput(target="localhost:50051")
        assert inp.target == "localhost:50051"

    def test_grpc_target_invalid_url(self):
        with pytest.raises(Exception):
            grpc.GrpcTargetInput(target="http://localhost:50051")

    def test_grpc_target_no_port(self):
        with pytest.raises(Exception):
            grpc.GrpcTargetInput(target="localhost")

    def test_grpc_target_invalid_port(self):
        with pytest.raises(Exception):
            grpc.GrpcTargetInput(target="localhost:99999")

    def test_grpc_stream_type_valid(self):
        inp = grpc.GrpcStreamAbuseInput(
            target="host:8080",
            service_name="svc.Foo",
            method_name="Bar",
            stream_type="bidi",
        )
        assert inp.stream_type == "bidi"

    def test_grpc_stream_type_invalid(self):
        with pytest.raises(Exception):
            grpc.GrpcStreamAbuseInput(
                target="host:8080",
                service_name="svc.Foo",
                method_name="Bar",
                stream_type="invalid",
            )

    def test_grpc_tamper_strategy_valid(self):
        inp = grpc.GrpcProtoTamperInput(
            target="host:8080",
            service_name="svc.Foo",
            method_name="Bar",
            tampering_strategies=["type_confusion", "field_overflow"],
        )
        assert len(inp.tampering_strategies) == 2

    def test_grpc_tamper_strategy_invalid(self):
        with pytest.raises(Exception):
            grpc.GrpcProtoTamperInput(
                target="host:8080",
                service_name="svc.Foo",
                method_name="Bar",
                tampering_strategies=["nonexistent_strategy"],
            )


class TestOwaspApiValidation:
    """Input validation for OWASP API tool models."""

    def test_api_target_valid_http(self):
        inp = owasp_api.ApiTargetInput(target_url="http://api.example.com")
        assert inp.target_url == "http://api.example.com"

    def test_api_target_valid_https(self):
        inp = owasp_api.ApiTargetInput(target_url="https://api.example.com/")
        assert inp.target_url == "https://api.example.com"  # trailing slash stripped

    def test_api_target_invalid_scheme(self):
        with pytest.raises(Exception):
            owasp_api.ApiTargetInput(target_url="ws://api.example.com")

    def test_api_target_no_host(self):
        with pytest.raises(Exception):
            owasp_api.ApiTargetInput(target_url="http://")

    def test_bola_http_method_valid(self):
        inp = owasp_api.BolaInput(
            target_url="http://x.com",
            http_method="DELETE",
        )
        assert inp.http_method == "DELETE"

    def test_bola_http_method_invalid(self):
        with pytest.raises(Exception):
            owasp_api.BolaInput(
                target_url="http://x.com",
                http_method="TRACE",
            )

    def test_resource_consumption_bounds(self):
        with pytest.raises(Exception):
            owasp_api.ResourceConsumptionInput(
                target_url="http://x.com",
                requests_per_second=0,  # min is 1
            )


# =========================================================================
# PART 3 — WebSocket tool execution tests
# =========================================================================


class TestWsConnectTest:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_connect_test(target_url="wss://example.com/ws")
        assert result["status"] == "completed"
        assert "findings" in result
        assert "vulnerability_count" in result
        assert result["target"] == "wss://example.com/ws"

    @pytest.mark.asyncio
    async def test_tls_enforcement_ws(self):
        with _patch_sandbox():
            result = await websocket.ws_connect_test(target_url="ws://example.com/ws")
        tls_finding = [f for f in result["findings"] if f.get("test") == "tls_enforcement"]
        assert len(tls_finding) == 1
        assert tls_finding[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_tls_enforcement_wss(self):
        with _patch_sandbox():
            result = await websocket.ws_connect_test(target_url="wss://example.com/ws")
        tls_finding = [f for f in result["findings"] if f.get("test") == "tls_enforcement"]
        assert len(tls_finding) == 1
        assert tls_finding[0]["tls"] is True

    @pytest.mark.asyncio
    async def test_has_test_id(self):
        with _patch_sandbox():
            result = await websocket.ws_connect_test(target_url="wss://a.com/ws")
        assert "test_id" in result
        assert len(result["test_id"]) == 8

    @pytest.mark.asyncio
    async def test_origin_validation_findings(self):
        with _patch_sandbox():
            result = await websocket.ws_connect_test(
                target_url="wss://a.com/ws",
                origin="https://legit.com",
            )
        origin_findings = [f for f in result["findings"] if f.get("test") == "origin_validation"]
        assert len(origin_findings) == 1


class TestWsMessageFuzz:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_message_fuzz(target_url="ws://a.com/ws")
        assert result["status"] == "completed"
        assert result["total_cases"] > 0
        assert "anomalies" in result

    @pytest.mark.asyncio
    async def test_custom_num_cases(self):
        with _patch_sandbox():
            result = await websocket.ws_message_fuzz(
                target_url="ws://a.com/ws",
                num_cases=10,
            )
        assert result["total_cases"] <= 10

    @pytest.mark.asyncio
    async def test_crash_detection(self):
        crash_stdout = json.dumps([
            {"sent_len": 10, "status": "error", "error": "Internal Server Error 500 crash"},
        ])
        with _patch_sandbox(_make_sandbox_result(stdout=crash_stdout)):
            result = await websocket.ws_message_fuzz(target_url="ws://a.com/ws")
        assert result["crashes"] >= 1


class TestWsInjection:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_injection(target_url="ws://a.com/ws")
        assert result["status"] == "completed"
        assert "findings" in result
        assert result["message_field"] == "data"

    @pytest.mark.asyncio
    async def test_custom_injection_types(self):
        with _patch_sandbox():
            result = await websocket.ws_injection(
                target_url="ws://a.com/ws",
                injection_types=["xss"],
            )
        assert any(f.get("injection_type") == "xss" for f in result["findings"])

    @pytest.mark.asyncio
    async def test_reflected_payload_detection(self):
        """If the sandbox returns a response containing the payload, it should be marked reflected."""
        xss_payload = "<script>alert(1)</script>"
        reflected_response = json.dumps({"response": f"echo: {xss_payload}"})
        with _patch_sandbox(_make_sandbox_result(stdout=reflected_response)):
            result = await websocket.ws_injection(
                target_url="ws://a.com/ws",
                injection_types=["xss"],
            )
        xss_findings = [f for f in result["findings"] if f.get("injection_type") == "xss"]
        assert len(xss_findings) == 1
        assert xss_findings[0]["vulnerable"] is True


class TestWsCswsh:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_cross_site_hijack(
                target_url="ws://a.com/ws",
                legitimate_origin="https://a.com",
            )
        assert result["status"] == "completed"
        assert "findings" in result

    @pytest.mark.asyncio
    async def test_hijack_detected_when_connected(self):
        connected_response = json.dumps({"connected": True, "data_access": True, "response": "data"})
        with _patch_sandbox(_make_sandbox_result(stdout=connected_response)):
            result = await websocket.ws_cross_site_hijack(
                target_url="ws://a.com/ws",
                legitimate_origin="https://a.com",
            )
        cswsh_findings = [f for f in result["findings"] if f.get("test") == "cswsh"]
        assert any(f.get("vulnerable") for f in cswsh_findings)


class TestWsRateLimit:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_rate_limit(target_url="ws://a.com/ws")
        assert result["status"] == "completed"
        assert "total_messages" in result

    @pytest.mark.asyncio
    async def test_no_rate_limit_detected(self):
        """When all messages are sent with no rejections, it should flag as vulnerable."""
        flood_result = json.dumps({"sent": 500, "rejected": 0, "elapsed": 2.0, "rate": 250.0})
        with _patch_sandbox(_make_sandbox_result(stdout=flood_result)):
            result = await websocket.ws_rate_limit(
                target_url="ws://a.com/ws",
                messages_per_second=100,
                duration_seconds=5,
            )
        rl_findings = [f for f in result["findings"] if f.get("test") == "rate_limiting"]
        assert len(rl_findings) == 1
        assert rl_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_rate_limit_active(self):
        flood_result = json.dumps({"sent": 200, "rejected": 300, "elapsed": 5.0, "rate": 40.0})
        with _patch_sandbox(_make_sandbox_result(stdout=flood_result)):
            result = await websocket.ws_rate_limit(
                target_url="ws://a.com/ws",
                messages_per_second=100,
                duration_seconds=5,
            )
        rl_findings = [f for f in result["findings"] if f.get("test") == "rate_limiting"]
        assert len(rl_findings) == 1
        assert rl_findings[0]["vulnerable"] is False


class TestWsAuthBypass:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await websocket.ws_auth_bypass(target_url="ws://a.com/ws")
        assert result["status"] == "completed"
        assert "techniques_tested" in result
        assert result["techniques_tested"] == 6

    @pytest.mark.asyncio
    async def test_bypass_detected(self):
        connected_response = json.dumps({"connected": True, "data_received": True, "response": "user data"})
        with _patch_sandbox(_make_sandbox_result(stdout=connected_response)):
            result = await websocket.ws_auth_bypass(
                target_url="ws://a.com/ws",
                bypass_techniques=["no_token"],
            )
        assert result["vulnerability_count"] >= 1

    @pytest.mark.asyncio
    async def test_all_blocked(self):
        blocked_response = json.dumps({"connected": False, "data_received": False, "error": "403 Forbidden"})
        with _patch_sandbox(_make_sandbox_result(stdout=blocked_response)):
            result = await websocket.ws_auth_bypass(
                target_url="ws://a.com/ws",
                bypass_techniques=["no_token", "empty_token"],
            )
        assert result["vulnerability_count"] == 0


# =========================================================================
# PART 4 — gRPC tool execution tests
# =========================================================================


class TestGrpcReflection:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_reflection(target="localhost:50051")
        assert result["status"] == "completed"
        assert "findings" in result
        assert result["target"] == "localhost:50051"

    @pytest.mark.asyncio
    async def test_reflection_enabled(self):
        svc_output = "myapp.v1.UserService\nmyapp.v1.AdminService\n"
        with _patch_sandbox(_make_sandbox_result(stdout=svc_output)):
            result = await grpc.grpc_reflection(target="localhost:50051")
        assert result["reflection_enabled"] is True
        assert len(result["services"]) == 2

    @pytest.mark.asyncio
    async def test_reflection_disabled(self):
        with _patch_sandbox(_make_sandbox_result(stdout="")):
            result = await grpc.grpc_reflection(target="localhost:50051")
        assert result["reflection_enabled"] is False

    @pytest.mark.asyncio
    async def test_no_tls_flagged(self):
        with _patch_sandbox():
            result = await grpc.grpc_reflection(target="localhost:50051", use_tls=False)
        tls_findings = [f for f in result["findings"] if f.get("test") == "tls_enforcement"]
        assert len(tls_findings) == 1
        assert tls_findings[0]["vulnerable"] is True


class TestGrpcMethodFuzz:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_method_fuzz(
                target="localhost:50051",
                service_name="myapp.v1.UserService",
                method_name="GetUser",
            )
        assert result["status"] == "completed"
        assert result["method"] == "myapp.v1.UserService/GetUser"
        assert result["total_cases"] > 0

    @pytest.mark.asyncio
    async def test_crash_detected(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=1, stderr="panic: runtime error: nil pointer dereference")):
            result = await grpc.grpc_method_fuzz(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
                num_cases=5,
            )
        assert result["crashes"] > 0

    @pytest.mark.asyncio
    async def test_all_accepted_flags_weak_validation(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=0, stdout='{"ok": true}')):
            result = await grpc.grpc_method_fuzz(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
                num_cases=5,
            )
        assert any(
            f.get("test") == "input_validation" and f.get("vulnerable")
            for f in result["findings"]
        )


class TestGrpcAuthTest:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_auth_test(target="localhost:50051")
        assert result["status"] == "completed"
        assert "findings" in result

    @pytest.mark.asyncio
    async def test_no_auth_required(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=0)):
            result = await grpc.grpc_auth_test(target="localhost:50051")
        noauth = [f for f in result["findings"] if f.get("test") == "no_auth"]
        assert len(noauth) == 1
        assert noauth[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_auth_required(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=1, stderr="Unauthenticated")):
            result = await grpc.grpc_auth_test(target="localhost:50051")
        noauth = [f for f in result["findings"] if f.get("test") == "no_auth"]
        assert noauth[0]["vulnerable"] is False


class TestGrpcStreamAbuse:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_stream_abuse(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="StreamBar",
            )
        assert result["status"] == "completed"
        assert result["stream_type"] == "server"

    @pytest.mark.asyncio
    async def test_flood_no_throttle(self):
        flood_output = json.dumps({"sent": 1000, "elapsed": 1.0, "rate": 1000.0})
        with _patch_sandbox(_make_sandbox_result(exit_code=0, stdout=flood_output)):
            result = await grpc.grpc_stream_abuse(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="StreamBar",
                flood_count=1000,
            )
        flood_findings = [f for f in result["findings"] if f.get("test") == "stream_flooding"]
        assert len(flood_findings) == 1
        assert flood_findings[0]["vulnerable"] is True


class TestGrpcProtoTampering:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_proto_tampering(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
            )
        assert result["status"] == "completed"
        assert len(result["strategies_tested"]) > 0

    @pytest.mark.asyncio
    async def test_crash_on_tampering(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=1, stderr="panic: nil pointer")):
            result = await grpc.grpc_proto_tampering(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
                tampering_strategies=["type_confusion"],
            )
        vuln_findings = [f for f in result["findings"] if f.get("vulnerable")]
        assert len(vuln_findings) > 0
        assert vuln_findings[0]["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_accepted_tampered_messages(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=0, stdout='{"result": "ok"}')):
            result = await grpc.grpc_proto_tampering(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
                tampering_strategies=["unknown_fields"],
            )
        uf_findings = [f for f in result["findings"] if "unknown_fields" in f.get("test", "")]
        assert len(uf_findings) == 1
        assert uf_findings[0]["vulnerable"] is True


class TestGrpcInterceptorBypass:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await grpc.grpc_interceptor_bypass(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
            )
        assert result["status"] == "completed"
        assert result["techniques_tested"] == 6

    @pytest.mark.asyncio
    async def test_bypass_via_header(self):
        with _patch_sandbox(_make_sandbox_result(exit_code=0, stdout='{"ok": true}')):
            result = await grpc.grpc_interceptor_bypass(
                target="localhost:50051",
                service_name="svc.Foo",
                method_name="Bar",
                bypass_techniques=["metadata_injection"],
            )
        assert result["vulnerability_count"] >= 1


# =========================================================================
# PART 5 — OWASP API Top 10 tool execution tests
# =========================================================================


class TestApiBola:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_bola_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API1:2023"

    @pytest.mark.asyncio
    async def test_bola_detected(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200")):
            result = await owasp_api.api_bola_test(
                target_url="http://api.example.com",
                valid_id="1",
                test_ids=["2", "3"],
            )
        bola_findings = [f for f in result["findings"] if f.get("test") == "bola_idor"]
        assert len(bola_findings) == 1
        assert bola_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_bola_not_detected(self):
        with _patch_sandbox(_make_sandbox_result(stdout="403")):
            result = await owasp_api.api_bola_test(
                target_url="http://api.example.com",
                test_ids=["2"],
            )
        bola_findings = [f for f in result["findings"] if f.get("test") == "bola_idor"]
        assert bola_findings[0]["vulnerable"] is False


class TestApiBrokenAuth:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_broken_auth_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API2:2023"

    @pytest.mark.asyncio
    async def test_default_creds_accepted(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200")):
            result = await owasp_api.api_broken_auth_test(
                target_url="http://api.example.com",
                test_weak_passwords=True,
                test_brute_force=False,
            )
        cred_findings = [f for f in result["findings"] if f.get("test") == "default_credentials"]
        assert len(cred_findings) == 1
        assert cred_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_brute_force_not_blocked(self):
        with _patch_sandbox(_make_sandbox_result(stdout="401")):
            result = await owasp_api.api_broken_auth_test(
                target_url="http://api.example.com",
                test_weak_passwords=False,
                test_brute_force=True,
                brute_force_attempts=10,
            )
        bf_findings = [f for f in result["findings"] if f.get("test") == "brute_force_protection"]
        assert len(bf_findings) == 1
        assert bf_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_brute_force_blocked(self):
        with _patch_sandbox(_make_sandbox_result(stdout="429")):
            result = await owasp_api.api_broken_auth_test(
                target_url="http://api.example.com",
                test_weak_passwords=False,
                test_brute_force=True,
                brute_force_attempts=5,
            )
        bf_findings = [f for f in result["findings"] if f.get("test") == "brute_force_protection"]
        assert len(bf_findings) == 1
        assert bf_findings[0]["vulnerable"] is False


class TestApiBopla:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_bopla_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API3:2023"

    @pytest.mark.asyncio
    async def test_excessive_exposure(self):
        response_with_sensitive = json.dumps({"id": 1, "name": "Alice", "role": "admin", "ssn": "123-45-6789"})
        with _patch_sandbox(_make_sandbox_result(stdout=response_with_sensitive)):
            result = await owasp_api.api_bopla_test(target_url="http://api.example.com")
        exposure_findings = [f for f in result["findings"] if f.get("test") == "excessive_data_exposure"]
        assert len(exposure_findings) == 1
        assert exposure_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_mass_assignment_accepted(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200")):
            result = await owasp_api.api_bopla_test(target_url="http://api.example.com")
        ma_findings = [f for f in result["findings"] if f.get("test") == "mass_assignment"]
        assert len(ma_findings) == 1
        assert ma_findings[0]["vulnerable"] is True


class TestApiResourceConsumption:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_resource_consumption_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API4:2023"

    @pytest.mark.asyncio
    async def test_no_rate_limit(self):
        flood_result = json.dumps({"success": 250, "rate_limited": 0, "errors": 0, "elapsed": 5.0})
        with _patch_sandbox(_make_sandbox_result(stdout=flood_result)):
            result = await owasp_api.api_resource_consumption_test(
                target_url="http://api.example.com",
                requests_per_second=50,
                duration_seconds=5,
            )
        rl = [f for f in result["findings"] if f.get("test") == "rate_limiting"]
        assert rl[0]["vulnerable"] is True


class TestApiBfla:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_bfla_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API5:2023"

    @pytest.mark.asyncio
    async def test_admin_accessible(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200")):
            result = await owasp_api.api_bfla_test(
                target_url="http://api.example.com",
                admin_endpoints=["/api/v1/admin/users"],
                http_methods=["GET"],
            )
        bfla_findings = [f for f in result["findings"] if f.get("test") == "bfla"]
        assert bfla_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_admin_blocked(self):
        with _patch_sandbox(_make_sandbox_result(stdout="403")):
            result = await owasp_api.api_bfla_test(
                target_url="http://api.example.com",
                admin_endpoints=["/api/v1/admin/users"],
                http_methods=["GET"],
            )
        bfla_findings = [f for f in result["findings"] if f.get("test") == "bfla"]
        assert bfla_findings[0]["vulnerable"] is False


class TestApiSsrf:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_ssrf_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API6:2023"

    @pytest.mark.asyncio
    async def test_ssrf_detected(self):
        # Simulate cloud metadata response
        ssrf_response = "ami-id: ami-12345\ninstance-id: i-1234567\n200"
        with _patch_sandbox(_make_sandbox_result(stdout=ssrf_response)):
            result = await owasp_api.api_ssrf_test(
                target_url="http://api.example.com",
                ssrf_targets=["http://169.254.169.254/latest/meta-data/"],
            )
        ssrf_findings = [f for f in result["findings"] if f.get("test") == "ssrf"]
        assert ssrf_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_ssrf_blocked(self):
        with _patch_sandbox(_make_sandbox_result(stdout="403")):
            result = await owasp_api.api_ssrf_test(
                target_url="http://api.example.com",
                ssrf_targets=["http://169.254.169.254/"],
            )
        ssrf_findings = [f for f in result["findings"] if f.get("test") == "ssrf"]
        assert ssrf_findings[0]["vulnerable"] is False


class TestApiSecurityMisconfig:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_security_misconfig_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API7:2023"

    @pytest.mark.asyncio
    async def test_cors_wildcard(self):
        cors_headers = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n"
        with _patch_sandbox(_make_sandbox_result(stdout=cors_headers)):
            result = await owasp_api.api_security_misconfig_test(
                target_url="http://api.example.com",
                check_cors=True,
                check_headers=False,
                check_methods=False,
                check_debug=False,
                check_default_creds=False,
            )
        cors_findings = [f for f in result["findings"] if f.get("test") == "cors_wildcard"]
        assert len(cors_findings) == 1
        assert cors_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_missing_security_headers(self):
        headers_text = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        with _patch_sandbox(_make_sandbox_result(stdout=headers_text)):
            result = await owasp_api.api_security_misconfig_test(
                target_url="http://api.example.com",
                check_cors=False,
                check_headers=True,
                check_methods=False,
                check_debug=False,
                check_default_creds=False,
            )
        hdr_findings = [f for f in result["findings"] if f.get("test") == "security_headers"]
        assert len(hdr_findings) == 1
        assert hdr_findings[0]["vulnerable"] is True


class TestApiInventory:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_inventory_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API8:2023"

    @pytest.mark.asyncio
    async def test_no_bot_detection(self):
        auto_result = json.dumps({"total": 100, "success": 100, "blocked": 0, "captcha": 0})
        with _patch_sandbox(_make_sandbox_result(stdout=auto_result)):
            result = await owasp_api.api_inventory_test(
                target_url="http://api.example.com",
                requests_count=100,
            )
        auto_findings = [f for f in result["findings"] if f.get("test") == "automated_threat_protection"]
        assert auto_findings[0]["vulnerable"] is True


class TestApiAssetManagement:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_asset_management_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API9:2023"

    @pytest.mark.asyncio
    async def test_multiple_versions_found(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200|application/json")):
            result = await owasp_api.api_asset_management_test(
                target_url="http://api.example.com",
                common_paths=["/api/v1", "/api/v2", "/api/v3"],
            )
        ver_findings = [f for f in result["findings"] if f.get("test") == "multiple_api_versions"]
        assert len(ver_findings) == 1
        assert ver_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_no_endpoints_found(self):
        with _patch_sandbox(_make_sandbox_result(stdout="404|")):
            result = await owasp_api.api_asset_management_test(
                target_url="http://api.example.com",
                common_paths=["/api/v99"],
            )
        assert result["vulnerability_count"] == 0


class TestApiLogging:
    @pytest.mark.asyncio
    async def test_basic_execution(self):
        with _patch_sandbox():
            result = await owasp_api.api_logging_test(target_url="http://api.example.com")
        assert result["status"] == "completed"
        assert result["owasp_category"] == "API10:2023"

    @pytest.mark.asyncio
    async def test_verbose_errors(self):
        verbose_error = "Traceback (most recent call last):\n  File \"/app/main.py\", line 42\nSyntaxError: invalid"
        with _patch_sandbox(_make_sandbox_result(stdout=verbose_error)):
            result = await owasp_api.api_logging_test(
                target_url="http://api.example.com",
                test_error_verbosity=True,
                test_log_injection=False,
                test_sensitive_data_logging=False,
            )
        err_findings = [f for f in result["findings"] if "error_verbosity" in f.get("test", "")]
        assert any(f.get("vulnerable") for f in err_findings)

    @pytest.mark.asyncio
    async def test_log_injection_accepted(self):
        with _patch_sandbox(_make_sandbox_result(stdout="200")):
            result = await owasp_api.api_logging_test(
                target_url="http://api.example.com",
                test_error_verbosity=False,
                test_log_injection=True,
                test_sensitive_data_logging=False,
            )
        log_findings = [f for f in result["findings"] if f.get("test") == "log_injection"]
        assert len(log_findings) == 1
        assert log_findings[0]["vulnerable"] is True

    @pytest.mark.asyncio
    async def test_sensitive_data_in_response(self):
        sensitive_response = json.dumps({"user": "bob", "password": "secret123", "api_key": "abc"})
        with _patch_sandbox(_make_sandbox_result(stdout=sensitive_response)):
            result = await owasp_api.api_logging_test(
                target_url="http://api.example.com",
                test_error_verbosity=False,
                test_log_injection=False,
                test_sensitive_data_logging=True,
            )
        sens_findings = [f for f in result["findings"] if f.get("test") == "sensitive_data_exposure"]
        assert len(sens_findings) == 1
        assert sens_findings[0]["vulnerable"] is True


# =========================================================================
# PART 6 — Edge case and integration tests
# =========================================================================


class TestEdgeCases:
    @pytest.mark.asyncio
    async def test_sandbox_timeout_handled(self):
        """Sandbox returning timed_out=True should not crash tools."""
        with _patch_sandbox(_make_sandbox_result(timed_out=True)):
            result = await websocket.ws_connect_test(target_url="wss://a.com/ws")
        assert result["status"] == "completed"

    @pytest.mark.asyncio
    async def test_empty_sandbox_output(self):
        with _patch_sandbox(_make_sandbox_result(stdout="", stderr="")):
            result = await grpc.grpc_reflection(target="localhost:50051")
        assert result["status"] == "completed"
        assert result["reflection_enabled"] is False

    @pytest.mark.asyncio
    async def test_malformed_json_from_sandbox(self):
        """If sandbox returns non-JSON, tools should handle gracefully."""
        with _patch_sandbox(_make_sandbox_result(stdout="not json at all {")):
            result = await websocket.ws_message_fuzz(target_url="ws://a.com/ws")
        assert result["status"] == "completed"

    @pytest.mark.asyncio
    async def test_result_structure_consistency(self):
        """All tools should return status, test_id, target, findings, vulnerability_count, summary."""
        with _patch_sandbox():
            ws_result = await websocket.ws_connect_test(target_url="wss://a.com/ws")
            grpc_result = await grpc.grpc_reflection(target="localhost:50051")
            api_result = await owasp_api.api_bola_test(target_url="http://api.example.com")

        for result in [ws_result, grpc_result, api_result]:
            assert "status" in result
            assert "test_id" in result
            assert "findings" in result
            assert "vulnerability_count" in result
            assert "summary" in result
            assert isinstance(result["findings"], list)
            assert isinstance(result["vulnerability_count"], int)

    @pytest.mark.asyncio
    async def test_grpc_port_zero(self):
        with pytest.raises(Exception):
            grpc.GrpcTargetInput(target="localhost:0")

    @pytest.mark.asyncio
    async def test_ws_url_with_path(self):
        inp = websocket.WsConnectInput(target_url="ws://example.com/api/v1/ws")
        assert "/api/v1/ws" in inp.target_url

    @pytest.mark.asyncio
    async def test_api_url_trailing_slash_stripped(self):
        inp = owasp_api.ApiTargetInput(target_url="https://api.example.com/")
        assert not inp.target_url.endswith("/")


class TestSandboxModule:
    """Tests for the DockerSandbox itself."""

    @pytest.mark.asyncio
    async def test_default_image(self):
        sb = DockerSandbox()
        assert sb.default_image == "dark-hemorrhage/tools:latest"

    @pytest.mark.asyncio
    async def test_custom_image(self):
        sb = DockerSandbox(default_image="custom:v1")
        assert sb.default_image == "custom:v1"

    @pytest.mark.asyncio
    async def test_execute_returns_result(self):
        sb = DockerSandbox()
        result = await sb.execute(command=["echo", "hello"])
        assert isinstance(result, SandboxResult)
        assert result.exit_code == 0

    @pytest.mark.asyncio
    async def test_execute_metadata(self):
        sb = DockerSandbox()
        result = await sb.execute(
            image="test:latest",
            command=["ls"],
            timeout=30,
            network_policy="none",
        )
        assert result.metadata["image"] == "test:latest"
        assert result.metadata["network_policy"] == "none"
