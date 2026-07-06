"""
tests.unit.test_advanced_modules - Tests for advanced exploitation modules
===========================================================================

Tests for PPL bypass, ETW-TI, DPAPI-NG, Diamond ticket, and Native token
manipulation modules.
"""

from __future__ import annotations

import pytest

from winxploit.modules.escalation.ppl.ppl_bypass import PPLBypassModule
from winxploit.modules.evasion.etw_ti import ETWThreatIntelBypass
from winxploit.modules.credential.hive.dpapi_ng import DPAPINGDecryption
from winxploit.modules.credential.kerberos.diamond_ticket import DiamondTicketModule
from winxploit.modules.escalation.token.native_token import NativeTokenModule
from winxploit.core.module_base import OpsecRating


# ---------------------------------------------------------------------------
# PPLBypassModule
# ---------------------------------------------------------------------------


class TestPPLBypass:
    """Tests for the PPL Bypass module."""

    def test_instantiation(self) -> None:
        mod = PPLBypassModule()
        assert mod is not None

    def test_name(self) -> None:
        assert PPLBypassModule.name == "escalation/ppl/ppl_bypass"

    def test_opsec_is_high(self) -> None:
        mod = PPLBypassModule()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_cleanup_supported(self) -> None:
        mod = PPLBypassModule()
        assert mod.cleanup_supported is True

    def test_method_choices(self) -> None:
        mod = PPLBypassModule()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"byovd", "usermode", "mimidrv"}
        assert set(method_opt.choices) == expected

    def test_driver_name_choices(self) -> None:
        mod = PPLBypassModule()
        driver_opt = mod.options.get("DRIVER_NAME")
        assert driver_opt is not None
        assert driver_opt.choices is not None
        # Should include at least rtcore64 and dbutil
        choices = set(driver_opt.choices)
        assert "rtcore64" in choices

    def test_mitre_attack_ids(self) -> None:
        mod = PPLBypassModule()
        assert "T1003.001" in mod.mitre_attack

    def test_has_session_option(self) -> None:
        mod = PPLBypassModule()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_has_method_option(self) -> None:
        mod = PPLBypassModule()
        option_names = {o.name for o in mod.options.values()}
        assert "METHOD" in option_names


# ---------------------------------------------------------------------------
# ETWThreatIntelBypass
# ---------------------------------------------------------------------------


class TestETWTI:
    """Tests for the ETW Threat Intelligence Bypass module."""

    def test_instantiation(self) -> None:
        mod = ETWThreatIntelBypass()
        assert mod is not None

    def test_name(self) -> None:
        assert ETWThreatIntelBypass.name == "evasion/etw_ti"

    def test_opsec_is_high(self) -> None:
        mod = ETWThreatIntelBypass()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_cleanup_supported(self) -> None:
        mod = ETWThreatIntelBypass()
        assert mod.cleanup_supported is True

    def test_method_choices(self) -> None:
        mod = ETWThreatIntelBypass()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"enumerate", "byovd"}
        assert set(method_opt.choices) == expected

    def test_mitre_includes_defense_evasion(self) -> None:
        mod = ETWThreatIntelBypass()
        assert "T1562.001" in mod.mitre_attack

    def test_has_session_option(self) -> None:
        mod = ETWThreatIntelBypass()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_driver_name_option_exists(self) -> None:
        mod = ETWThreatIntelBypass()
        option_names = {o.name for o in mod.options.values()}
        assert "DRIVER_NAME" in option_names


# ---------------------------------------------------------------------------
# DPAPINGDecryption
# ---------------------------------------------------------------------------


class TestDPAPINGDecryption:
    """Tests for the DPAPI-NG Decryption module."""

    def test_instantiation(self) -> None:
        mod = DPAPINGDecryption()
        assert mod is not None

    def test_name(self) -> None:
        assert DPAPINGDecryption.name == "credential/hive/dpapi_ng"

    def test_opsec_is_high(self) -> None:
        mod = DPAPINGDecryption()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_target_choices(self) -> None:
        mod = DPAPINGDecryption()
        target_opt = mod.options.get("TARGET")
        assert target_opt is not None
        assert target_opt.choices is not None
        expected = {"laps", "ngc", "generic"}
        assert set(target_opt.choices) == expected

    def test_target_default_is_laps(self) -> None:
        mod = DPAPINGDecryption()
        target_opt = mod.options.get("TARGET")
        assert target_opt is not None
        assert target_opt.default == "laps"

    def test_mitre_attack_id(self) -> None:
        mod = DPAPINGDecryption()
        assert "T1555.004" in mod.mitre_attack

    def test_cleanup_not_supported(self) -> None:
        mod = DPAPINGDecryption()
        assert mod.cleanup_supported is False

    def test_has_required_options(self) -> None:
        mod = DPAPINGDecryption()
        option_names = {o.name for o in mod.options.values()}
        # Should have SESSION or DOMAIN-related options
        assert "SESSION" in option_names or "DOMAIN" in option_names


# ---------------------------------------------------------------------------
# DiamondTicketModule
# ---------------------------------------------------------------------------


class TestDiamondTicket:
    """Tests for the Diamond Ticket module."""

    def test_instantiation(self) -> None:
        mod = DiamondTicketModule()
        assert mod is not None

    def test_name(self) -> None:
        assert DiamondTicketModule.name == "credential/kerberos/diamond_ticket"

    def test_opsec_is_low(self) -> None:
        mod = DiamondTicketModule()
        assert mod.opsec_rating == OpsecRating.LOW

    def test_cleanup_supported(self) -> None:
        mod = DiamondTicketModule()
        assert mod.cleanup_supported is True

    def test_method_choices(self) -> None:
        mod = DiamondTicketModule()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"diamond", "sapphire"}
        assert set(method_opt.choices) == expected

    def test_has_krbtgt_hash_option(self) -> None:
        mod = DiamondTicketModule()
        option_names = {o.name for o in mod.options.values()}
        assert "KRBTGT_HASH" in option_names

    def test_has_target_groups_option(self) -> None:
        mod = DiamondTicketModule()
        option_names = {o.name for o in mod.options.values()}
        assert "TARGET_GROUPS" in option_names

    def test_mitre_attack_id(self) -> None:
        mod = DiamondTicketModule()
        assert "T1558.001" in mod.mitre_attack

    def test_has_domain_option(self) -> None:
        mod = DiamondTicketModule()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names

    def test_has_username_option(self) -> None:
        mod = DiamondTicketModule()
        option_names = {o.name for o in mod.options.values()}
        assert "USERNAME" in option_names


# ---------------------------------------------------------------------------
# NativeTokenModule
# ---------------------------------------------------------------------------


class TestNativeToken:
    """Tests for the Native Token Manipulation module."""

    def test_instantiation(self) -> None:
        mod = NativeTokenModule()
        assert mod is not None

    def test_name(self) -> None:
        assert NativeTokenModule.name == "escalation/token/native_token"

    def test_opsec_is_low(self) -> None:
        mod = NativeTokenModule()
        assert mod.opsec_rating == OpsecRating.LOW

    def test_cleanup_supported(self) -> None:
        mod = NativeTokenModule()
        assert mod.cleanup_supported is True

    def test_method_choices(self) -> None:
        mod = NativeTokenModule()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"token_theft", "pipe_impersonation", "handle_dup", "enable_priv"}
        assert set(method_opt.choices) == expected

    def test_mitre_attack_ids(self) -> None:
        mod = NativeTokenModule()
        assert "T1134" in mod.mitre_attack
        assert "T1134.001" in mod.mitre_attack
        assert "T1134.003" in mod.mitre_attack

    def test_has_session_option(self) -> None:
        mod = NativeTokenModule()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_has_method_option(self) -> None:
        mod = NativeTokenModule()
        option_names = {o.name for o in mod.options.values()}
        assert "METHOD" in option_names

    def test_target_os_is_windows(self) -> None:
        mod = NativeTokenModule()
        assert any("Windows" in t for t in mod.target_os)


# ---------------------------------------------------------------------------
# Cross-module validation
# ---------------------------------------------------------------------------


class TestAdvancedModulesCrossValidation:
    """Cross-cutting tests for all advanced modules."""

    def test_all_have_descriptions(self) -> None:
        modules = [
            PPLBypassModule(),
            ETWThreatIntelBypass(),
            DPAPINGDecryption(),
            DiamondTicketModule(),
            NativeTokenModule(),
        ]
        for mod in modules:
            assert mod.description, f"{mod.name} has no description"
            assert len(mod.description) > 20, (
                f"{mod.name} description too short"
            )

    def test_all_have_authors(self) -> None:
        modules = [
            PPLBypassModule(),
            ETWThreatIntelBypass(),
            DPAPINGDecryption(),
            DiamondTicketModule(),
            NativeTokenModule(),
        ]
        for mod in modules:
            assert len(mod.authors) >= 1, f"{mod.name} has no authors"

    def test_all_have_references(self) -> None:
        modules = [
            PPLBypassModule(),
            ETWThreatIntelBypass(),
            DPAPINGDecryption(),
            DiamondTicketModule(),
            NativeTokenModule(),
        ]
        for mod in modules:
            assert len(mod.references) >= 1, f"{mod.name} has no references"

    def test_all_target_windows(self) -> None:
        modules = [
            PPLBypassModule(),
            ETWThreatIntelBypass(),
            DPAPINGDecryption(),
            DiamondTicketModule(),
            NativeTokenModule(),
        ]
        for mod in modules:
            assert any("Windows" in t for t in mod.target_os), (
                f"{mod.name} does not target Windows"
            )

    def test_all_have_options(self) -> None:
        modules = [
            PPLBypassModule(),
            ETWThreatIntelBypass(),
            DPAPINGDecryption(),
            DiamondTicketModule(),
            NativeTokenModule(),
        ]
        for mod in modules:
            assert len(mod.options) >= 2, (
                f"{mod.name} has fewer than 2 options"
            )
