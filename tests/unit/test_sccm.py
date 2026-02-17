"""
tests.unit.test_sccm - Tests for SCCM attack modules
======================================================
"""

from __future__ import annotations

import pytest

from winxploit.modules.ad.sccm.enumerator import SCCMEnumerator
from winxploit.modules.ad.sccm.credential_extraction import SCCMCredentialExtraction
from winxploit.modules.ad.sccm.client_push import SCCMClientPushAbuse
from winxploit.modules.ad.sccm.admin_abuse import SCCMAdminAbuse
from winxploit.modules.ad.sccm.site_takeover import SCCMSiteTakeover
from winxploit.core.module_base import OpsecRating


# ---------------------------------------------------------------------------
# All SCCM modules
# ---------------------------------------------------------------------------


class TestSCCMModules:
    """Verify all SCCM modules instantiate and have correct metadata."""

    def test_enumerator_instantiates(self) -> None:
        mod = SCCMEnumerator()
        assert mod is not None

    def test_credential_extraction_instantiates(self) -> None:
        mod = SCCMCredentialExtraction()
        assert mod is not None

    def test_client_push_instantiates(self) -> None:
        mod = SCCMClientPushAbuse()
        assert mod is not None

    def test_admin_abuse_instantiates(self) -> None:
        mod = SCCMAdminAbuse()
        assert mod is not None

    def test_site_takeover_instantiates(self) -> None:
        mod = SCCMSiteTakeover()
        assert mod is not None

    def test_correct_names(self) -> None:
        assert SCCMEnumerator.name == "ad/sccm/enumerator"
        assert SCCMCredentialExtraction.name == "ad/sccm/credential_extraction"
        assert SCCMClientPushAbuse.name == "ad/sccm/client_push"
        assert SCCMAdminAbuse.name == "ad/sccm/admin_abuse"
        assert SCCMSiteTakeover.name == "ad/sccm/site_takeover"

    def test_all_have_mitre_attack(self) -> None:
        modules = [
            SCCMEnumerator(),
            SCCMCredentialExtraction(),
            SCCMClientPushAbuse(),
            SCCMAdminAbuse(),
            SCCMSiteTakeover(),
        ]
        for mod in modules:
            assert len(mod.mitre_attack) >= 1, f"{mod.name} missing MITRE ATT&CK IDs"

    def test_all_have_required_options(self) -> None:
        """Each SCCM module should have DOMAIN or similar required options."""
        # Enumerator needs DOMAIN
        mod = SCCMEnumerator()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names

        # Credential extraction needs SESSION
        mod2 = SCCMCredentialExtraction()
        option_names2 = {o.name for o in mod2.options.values()}
        assert "SESSION" in option_names2


# ---------------------------------------------------------------------------
# SCCMEnumerator
# ---------------------------------------------------------------------------


class TestEnumerator:
    """Tests for SCCMEnumerator module metadata and options."""

    def test_opsec_is_low(self) -> None:
        mod = SCCMEnumerator()
        assert mod.opsec_rating == OpsecRating.LOW

    def test_method_option_has_choices(self) -> None:
        mod = SCCMEnumerator()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected_choices = {"ldap", "dns", "wmi", "all"}
        assert set(method_opt.choices) == expected_choices

    def test_method_default_is_all(self) -> None:
        mod = SCCMEnumerator()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.default == "all"

    def test_has_required_options(self) -> None:
        mod = SCCMEnumerator()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names
        assert "USERNAME" in option_names
        assert "DC_HOST" in option_names
        assert "METHOD" in option_names


# ---------------------------------------------------------------------------
# SCCMCredentialExtraction
# ---------------------------------------------------------------------------


class TestCredentialExtraction:
    """Tests for SCCMCredentialExtraction module metadata and options."""

    def test_opsec_is_medium(self) -> None:
        mod = SCCMCredentialExtraction()
        assert mod.opsec_rating == OpsecRating.MEDIUM

    def test_has_session_option(self) -> None:
        mod = SCCMCredentialExtraction()
        option_names = {o.name for o in mod.options.values()}
        assert "SESSION" in option_names

    def test_has_method_option(self) -> None:
        mod = SCCMCredentialExtraction()
        option_names = {o.name for o in mod.options.values()}
        assert "METHOD" in option_names

    def test_method_choices(self) -> None:
        mod = SCCMCredentialExtraction()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"naa", "task_sequence", "collection_vars", "all"}
        assert set(method_opt.choices) == expected

    def test_mitre_attack_id(self) -> None:
        mod = SCCMCredentialExtraction()
        assert "T1552.006" in mod.mitre_attack


# ---------------------------------------------------------------------------
# SCCMAdminAbuse
# ---------------------------------------------------------------------------


class TestAdminAbuse:
    """Tests for SCCMAdminAbuse module metadata and options."""

    def test_opsec_is_high(self) -> None:
        mod = SCCMAdminAbuse()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_cleanup_supported(self) -> None:
        mod = SCCMAdminAbuse()
        assert mod.cleanup_supported is True

    def test_has_command_option(self) -> None:
        mod = SCCMAdminAbuse()
        option_names = {o.name for o in mod.options.values()}
        assert "COMMAND" in option_names

    def test_method_choices(self) -> None:
        mod = SCCMAdminAbuse()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"cmpivot", "script", "deploy"}
        assert set(method_opt.choices) == expected

    def test_mitre_attack_id(self) -> None:
        mod = SCCMAdminAbuse()
        assert "T1072" in mod.mitre_attack


# ---------------------------------------------------------------------------
# SCCMSiteTakeover
# ---------------------------------------------------------------------------


class TestSiteTakeover:
    """Tests for SCCMSiteTakeover module metadata and options."""

    def test_opsec_is_high(self) -> None:
        mod = SCCMSiteTakeover()
        assert mod.opsec_rating == OpsecRating.HIGH

    def test_method_choices_include_relay_pxe_rogue(self) -> None:
        mod = SCCMSiteTakeover()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.choices is not None
        expected = {"relay", "pxe", "rogue"}
        assert set(method_opt.choices) == expected

    def test_method_default_is_relay(self) -> None:
        mod = SCCMSiteTakeover()
        method_opt = mod.options.get("METHOD")
        assert method_opt is not None
        assert method_opt.default == "relay"

    def test_has_domain_option(self) -> None:
        mod = SCCMSiteTakeover()
        option_names = {o.name for o in mod.options.values()}
        assert "DOMAIN" in option_names

    def test_mitre_attack_ids(self) -> None:
        mod = SCCMSiteTakeover()
        assert "T1557.001" in mod.mitre_attack
        assert "T1072" in mod.mitre_attack

    def test_cleanup_not_supported(self) -> None:
        mod = SCCMSiteTakeover()
        assert mod.cleanup_supported is False
