"""
tests.unit.test_azure - Tests for Azure AD attack modules
===========================================================
"""

from __future__ import annotations

import pytest

from winxploit.modules.ad.azure.enumerator import AzureADEnumerator
from winxploit.modules.ad.azure.prt_theft import PRTTheftModule
from winxploit.modules.ad.azure.aadc_exploit import AADConnectExploit
from winxploit.modules.ad.azure.seamless_sso import SeamlessSSOAbuse
from winxploit.modules.ad.azure.managed_identity import ManagedIdentityAbuse
from winxploit.core.module_base import OpsecRating


# ---------------------------------------------------------------------------
# All Azure modules instantiation
# ---------------------------------------------------------------------------


class TestAzureModulesInstantiation:
    """Verify all Azure AD modules instantiate without error."""

    def test_enumerator_instantiates(self) -> None:
        mod = AzureADEnumerator()
        assert mod is not None

    def test_prt_theft_instantiates(self) -> None:
        mod = PRTTheftModule()
        assert mod is not None

    def test_aadc_exploit_instantiates(self) -> None:
        mod = AADConnectExploit()
        assert mod is not None

    def test_seamless_sso_instantiates(self) -> None:
        mod = SeamlessSSOAbuse()
        assert mod is not None

    def test_managed_identity_instantiates(self) -> None:
        mod = ManagedIdentityAbuse()
        assert mod is not None


# ---------------------------------------------------------------------------
# MITRE ATT&CK IDs
# ---------------------------------------------------------------------------


class TestAzureMitreAttack:
    """Verify correct MITRE ATT&CK IDs for all Azure modules."""

    def test_enumerator_mitre(self) -> None:
        mod = AzureADEnumerator()
        assert "T1087.004" in mod.mitre_attack

    def test_prt_theft_mitre(self) -> None:
        mod = PRTTheftModule()
        assert "T1528" in mod.mitre_attack

    def test_aadc_exploit_mitre(self) -> None:
        mod = AADConnectExploit()
        assert "T1003.006" in mod.mitre_attack

    def test_seamless_sso_mitre(self) -> None:
        mod = SeamlessSSOAbuse()
        assert "T1558.002" in mod.mitre_attack

    def test_managed_identity_mitre(self) -> None:
        mod = ManagedIdentityAbuse()
        assert "T1552.005" in mod.mitre_attack


# ---------------------------------------------------------------------------
# OPSEC ratings
# ---------------------------------------------------------------------------


class TestAzureOpsecRatings:
    """Verify OPSEC ratings for Azure modules match expectations."""

    def test_enumerator_opsec_low(self) -> None:
        mod = AzureADEnumerator()
        assert mod.opsec_rating == OpsecRating.LOW

    def test_prt_theft_opsec_high(self) -> None:
        mod = PRTTheftModule()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_aadc_exploit_opsec_high(self) -> None:
        mod = AADConnectExploit()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_seamless_sso_opsec_medium(self) -> None:
        mod = SeamlessSSOAbuse()
        assert mod.opsec_rating == OpsecRating.MEDIUM

    def test_managed_identity_opsec_low(self) -> None:
        mod = ManagedIdentityAbuse()
        assert mod.opsec_rating == OpsecRating.LOW


# ---------------------------------------------------------------------------
# Module names
# ---------------------------------------------------------------------------


class TestAzureModuleNames:
    """Verify correct module names."""

    def test_enumerator_name(self) -> None:
        assert AzureADEnumerator.name == "ad/azure/enumerator"

    def test_prt_theft_name(self) -> None:
        assert PRTTheftModule.name == "ad/azure/prt_theft"

    def test_aadc_exploit_name(self) -> None:
        assert AADConnectExploit.name == "ad/azure/aadc_exploit"

    def test_seamless_sso_name(self) -> None:
        assert SeamlessSSOAbuse.name == "ad/azure/seamless_sso"

    def test_managed_identity_name(self) -> None:
        assert ManagedIdentityAbuse.name == "ad/azure/managed_identity"


# ---------------------------------------------------------------------------
# Required options
# ---------------------------------------------------------------------------


class TestAzureRequiredOptions:
    """Verify required options are present on Azure modules."""

    def test_enumerator_has_domain_option(self) -> None:
        mod = AzureADEnumerator()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names

    def test_prt_theft_has_session_option(self) -> None:
        mod = PRTTheftModule()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_aadc_exploit_has_session_option(self) -> None:
        mod = AADConnectExploit()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_seamless_sso_has_domain_option(self) -> None:
        mod = SeamlessSSOAbuse()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names

    def test_managed_identity_has_session_option(self) -> None:
        mod = ManagedIdentityAbuse()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names


# ---------------------------------------------------------------------------
# Cleanup support
# ---------------------------------------------------------------------------


class TestAzureCleanupSupport:
    """Verify cleanup support flags for Azure modules."""

    def test_all_azure_modules_cleanup_not_supported(self) -> None:
        """Azure modules are read-only / token-based, no cleanup needed."""
        modules = [
            AzureADEnumerator(),
            PRTTheftModule(),
            AADConnectExploit(),
            SeamlessSSOAbuse(),
            ManagedIdentityAbuse(),
        ]
        for mod in modules:
            assert mod.cleanup_supported is False, (
                f"{mod.name} unexpectedly supports cleanup"
            )


# ---------------------------------------------------------------------------
# Target OS
# ---------------------------------------------------------------------------


class TestAzureTargetOS:
    """Verify target OS is Windows for all Azure modules."""

    def test_all_target_windows(self) -> None:
        modules = [
            AzureADEnumerator(),
            PRTTheftModule(),
            AADConnectExploit(),
            SeamlessSSOAbuse(),
            ManagedIdentityAbuse(),
        ]
        for mod in modules:
            assert any("Windows" in t for t in mod.target_os), (
                f"{mod.name} does not target Windows"
            )
