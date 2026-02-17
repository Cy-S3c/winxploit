"""
tests.unit.test_defense_check - Tests for defense posture detection
===================================================================
"""

from __future__ import annotations

import asyncio

import pytest

from winxploit.utils.defense_check import (
    DefensePosture,
    _ASR_RULES,
    _EDR_SIGNATURES,
)


class TestDefensePosture:
    """Tests for the DefensePosture dataclass."""

    def test_default_not_hardened(self) -> None:
        posture = DefensePosture()
        assert posture.is_hardened is False

    def test_hardened_with_edr(self) -> None:
        posture = DefensePosture(edr_products=["CrowdStrike Falcon"])
        assert posture.is_hardened is True

    def test_hardened_with_credential_guard(self) -> None:
        posture = DefensePosture(credential_guard=True)
        assert posture.is_hardened is True

    def test_hardened_with_lsa_ppl(self) -> None:
        posture = DefensePosture(lsa_ppl=True)
        assert posture.is_hardened is True

    def test_hardened_with_hvci(self) -> None:
        posture = DefensePosture(hvci_enabled=True)
        assert posture.is_hardened is True

    def test_hardened_with_wdac(self) -> None:
        posture = DefensePosture(wdac_enforced=True)
        assert posture.is_hardened is True

    def test_hardened_with_asr(self) -> None:
        posture = DefensePosture(
            asr_rules={"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block LSASS"}
        )
        assert posture.is_hardened is True

    def test_summary_clean(self) -> None:
        posture = DefensePosture()
        assert "No significant defenses" in posture.summary()

    def test_summary_with_defenses(self) -> None:
        posture = DefensePosture(
            edr_products=["CrowdStrike Falcon"],
            credential_guard=True,
            lsa_ppl=True,
        )
        summary = posture.summary()
        assert "CrowdStrike" in summary
        assert "Credential Guard" in summary
        assert "RunAsPPL" in summary

    def test_summary_applocker(self) -> None:
        posture = DefensePosture(applocker_enabled=True)
        assert "AppLocker" in posture.summary()

    def test_summary_clm(self) -> None:
        posture = DefensePosture(clm_enabled=True)
        assert "CLM" in posture.summary()


class TestEdrSignatures:
    """Validate EDR signature database completeness."""

    def test_major_vendors_covered(self) -> None:
        vendors = list(_EDR_SIGNATURES.keys())
        assert "CrowdStrike Falcon" in vendors
        assert "SentinelOne" in vendors
        assert "Microsoft Defender ATP" in vendors
        assert "Carbon Black" in vendors
        assert "Cortex XDR" in vendors

    def test_each_vendor_has_signatures(self) -> None:
        for vendor, sigs in _EDR_SIGNATURES.items():
            assert len(sigs) >= 2, f"{vendor} has too few signatures"


class TestAsrRules:
    """Validate ASR rule GUID database."""

    def test_lsass_rule_present(self) -> None:
        assert "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" in _ASR_RULES

    def test_driver_rule_present(self) -> None:
        assert "56a863a9-875e-4185-98a7-b882c64b5ce5" in _ASR_RULES

    def test_all_guids_valid_format(self) -> None:
        import re
        guid_pattern = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        )
        for guid in _ASR_RULES:
            assert guid_pattern.match(guid), f"Invalid GUID: {guid}"

    def test_minimum_rules_tracked(self) -> None:
        assert len(_ASR_RULES) >= 10
