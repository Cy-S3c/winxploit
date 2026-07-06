"""
winxploit.utils.defense_check - Pre-Flight Defense Posture Detection
====================================================================

Provides async functions to detect security defenses on a target before
module execution.  Every check is non-destructive and read-only.

Usage::

    from winxploit.utils.defense_check import get_defense_posture

    posture = await get_defense_posture(session)
    if posture.credential_guard:
        print("Credential Guard is active — LSASS dumping will fail")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Known EDR / AV process names and service names
# ---------------------------------------------------------------------------

_EDR_SIGNATURES: dict[str, list[str]] = {
    "CrowdStrike Falcon": [
        "csfalconservice", "csfalconcontainer", "csagent",
        "CSFalconService.exe", "CSFalconContainer.exe",
    ],
    "SentinelOne": [
        "sentinelagent", "sentinelone", "sentinelhelperservice",
        "SentinelAgent.exe", "SentinelServiceHost.exe",
    ],
    "Microsoft Defender ATP": [
        "sense", "mssense",
        "MsSense.exe", "SenseIR.exe", "SenseCncProxy.exe",
    ],
    "Microsoft Defender AV": [
        "windefend", "msmpeng",
        "MsMpEng.exe", "NisSrv.exe", "SecurityHealthService.exe",
    ],
    "Carbon Black": [
        "cbdefense", "carbonblack", "cb",
        "RepMgr.exe", "RepUtils.exe", "RepWSC.exe",
    ],
    "Cortex XDR": [
        "cyserver", "cytray", "traps",
        "cyserver.exe", "CylanceSvc.exe", "Traps.exe",
    ],
    "Symantec / Broadcom": [
        "sepmaster", "smc", "ccsvchst",
        "ccSvcHst.exe", "SmcGui.exe", "Rtvscan.exe",
    ],
    "Trend Micro": [
        "tmntsrv", "tmccsf", "ntrtscan",
        "PccNTMon.exe", "NTRTScan.exe", "TMBMSRV.exe",
    ],
    "ESET": [
        "ekrn", "egui",
        "ekrn.exe", "egui.exe",
    ],
    "Kaspersky": [
        "avp", "kavfs",
        "avp.exe", "avpui.exe",
    ],
    "Sophos": [
        "sophossps", "savservice", "hmpalert",
        "SavService.exe", "ALMon.exe", "HitmanPro.Alert.exe",
    ],
    "Elastic Defend": [
        "elastic-agent", "elastic-endpoint",
        "elastic-agent.exe", "elastic-endpoint.exe",
    ],
}

# Well-known Defender ASR rule GUIDs.
_ASR_RULES: dict[str, str] = {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from LSASS",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block Office creating child processes",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted/unsigned processes from USB",
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Block Win32 API calls from Office macros",
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": "Block Adobe Reader from creating child processes",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Block Office from creating executable content",
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Block Office from injecting code into other processes",
    "26190899-1602-49e8-8b27-eb1d0a1ce869": "Block Office communication app from creating child processes",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
    "01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
}


# ---------------------------------------------------------------------------
# Defense posture dataclass
# ---------------------------------------------------------------------------


@dataclass
class DefensePosture:
    """Aggregated defense posture of a target system.

    Attributes:
        edr_products: List of detected EDR/AV product names.
        asr_rules: Dict of active ASR rule GUID → description.
        asr_audit_rules: Dict of ASR rules in audit mode only.
        applocker_enabled: Whether AppLocker is enforcing.
        applocker_rules: Summary of AppLocker rule types.
        clm_enabled: Whether PowerShell CLM is active.
        credential_guard: Whether Credential Guard protects LSASS.
        lsa_ppl: Whether LSA runs as PPL (RunAsPPL).
        wdac_enforced: Whether WDAC/CI policy is enforcing.
        hvci_enabled: Whether HVCI/VBS is active.
        errors: List of errors encountered during detection.
    """

    edr_products: list[str] = field(default_factory=list)
    asr_rules: dict[str, str] = field(default_factory=dict)
    asr_audit_rules: dict[str, str] = field(default_factory=dict)
    applocker_enabled: bool = False
    applocker_rules: dict[str, int] = field(default_factory=dict)
    clm_enabled: bool = False
    credential_guard: bool = False
    lsa_ppl: bool = False
    wdac_enforced: bool = False
    hvci_enabled: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def is_hardened(self) -> bool:
        """Return ``True`` if significant defenses are detected."""
        return bool(
            self.edr_products
            or self.asr_rules
            or self.credential_guard
            or self.lsa_ppl
            or self.wdac_enforced
            or self.hvci_enabled
        )

    def summary(self) -> str:
        """Return a human-readable summary of the defense posture."""
        lines: list[str] = []
        if self.edr_products:
            lines.append(f"EDR/AV: {', '.join(self.edr_products)}")
        if self.asr_rules:
            lines.append(f"ASR rules (enforcing): {len(self.asr_rules)}")
        if self.asr_audit_rules:
            lines.append(f"ASR rules (audit): {len(self.asr_audit_rules)}")
        if self.applocker_enabled:
            lines.append("AppLocker: ENFORCING")
        if self.clm_enabled:
            lines.append("PowerShell CLM: ACTIVE")
        if self.credential_guard:
            lines.append("Credential Guard: ACTIVE")
        if self.lsa_ppl:
            lines.append("LSA PPL (RunAsPPL): ACTIVE")
        if self.wdac_enforced:
            lines.append("WDAC: ENFORCING")
        if self.hvci_enabled:
            lines.append("HVCI/VBS: ACTIVE")
        if not lines:
            lines.append("No significant defenses detected")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Detection functions
# ---------------------------------------------------------------------------


async def check_edr_presence(session: Any) -> list[str]:
    """Detect EDR/AV products via process list and service queries.

    Args:
        session: Active session to the target.

    Returns:
        List of detected product names.
    """
    detected: list[str] = []

    try:
        # Get process list.
        result = await session.execute('tasklist /FO CSV /NH')
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        stdout_lower = stdout.lower()

        # Get service list.
        svc_result = await session.execute('sc query state= all')
        svc_stdout = svc_result.stdout if hasattr(svc_result, "stdout") else str(svc_result)
        svc_lower = svc_stdout.lower()

        combined = stdout_lower + "\n" + svc_lower

        for product, signatures in _EDR_SIGNATURES.items():
            for sig in signatures:
                if sig.lower() in combined:
                    if product not in detected:
                        detected.append(product)
                    break

    except Exception as exc:
        logger.debug("EDR detection failed: %s", exc)

    return detected


async def check_asr_rules(session: Any) -> tuple[dict[str, str], dict[str, str]]:
    """Query Defender ASR (Attack Surface Reduction) rules.

    Distinguishes between enforcing rules (Block mode) and audit-only
    rules (Audit mode).

    Args:
        session: Active session to the target.

    Returns:
        Tuple of (enforcing_rules, audit_rules) as GUID→description dicts.
    """
    enforcing: dict[str, str] = {}
    audit: dict[str, str] = {}

    try:
        # Query via PowerShell Get-MpPreference.
        result = await session.execute(
            'powershell -NoProfile -Command "'
            "(Get-MpPreference).AttackSurfaceReductionRules_Ids | "
            "ForEach-Object { $id=$_; $action=(Get-MpPreference)."
            "AttackSurfaceReductionRules_Actions["
            "(Get-MpPreference).AttackSurfaceReductionRules_Ids.IndexOf($id)];"
            ' Write-Output "$id=$action" }"'
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)

        for line in stdout.splitlines():
            line = line.strip()
            if "=" not in line:
                continue
            guid, _, action_str = line.partition("=")
            guid = guid.strip().lower()
            action_str = action_str.strip()

            description = _ASR_RULES.get(guid, f"Unknown ASR rule ({guid})")

            try:
                action = int(action_str)
            except ValueError:
                continue

            if action == 1:  # Block
                enforcing[guid] = description
            elif action == 2:  # Audit
                audit[guid] = description
            # 0 = Disabled, 6 = Warn

    except Exception as exc:
        logger.debug("ASR rule query failed: %s", exc)

    return enforcing, audit


async def check_applocker_status(session: Any) -> tuple[bool, dict[str, int]]:
    """Check if AppLocker is enabled and enumerate rule counts.

    Args:
        session: Active session to the target.

    Returns:
        Tuple of (enabled, rule_counts) where rule_counts maps
        rule type ("Exe", "Script", etc.) to count.
    """
    enabled = False
    rules: dict[str, int] = {}

    try:
        # Check if AppIDSvc service is running.
        result = await session.execute("sc query AppIDSvc")
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        if "RUNNING" in stdout.upper() or "4" in stdout:
            enabled = True

        # Query rule counts via registry.
        for rule_type in ("Exe", "Msi", "Script", "Dll", "Appx"):
            reg_result = await session.execute(
                f"reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\"
                f"SrpV2\\{rule_type} /s 2>nul"
            )
            reg_stdout = reg_result.stdout if hasattr(reg_result, "stdout") else str(reg_result)
            # Count rule entries (lines containing "Value").
            count = len(re.findall(r"REG_SZ", reg_stdout))
            if count > 0:
                rules[rule_type] = count

    except Exception as exc:
        logger.debug("AppLocker check failed: %s", exc)

    return enabled, rules


async def check_clm_status(session: Any) -> bool:
    """Check if PowerShell Constrained Language Mode is active.

    Args:
        session: Active session to the target.

    Returns:
        ``True`` if CLM is enforcing.
    """
    try:
        result = await session.execute(
            'powershell -NoProfile -Command "$ExecutionContext.SessionState.LanguageMode"'
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        return "constrainedlanguage" in stdout.lower()
    except Exception as exc:
        logger.debug("CLM check failed: %s", exc)
        return False


async def check_credential_guard(session: Any) -> tuple[bool, bool]:
    """Check for Credential Guard and LSA PPL (RunAsPPL).

    Args:
        session: Active session to the target.

    Returns:
        Tuple of (credential_guard_active, lsa_ppl_active).
    """
    cred_guard = False
    lsa_ppl = False

    try:
        # Check RunAsPPL via registry.
        result = await session.execute(
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa "
            "/v RunAsPPL 2>nul"
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        if "0x1" in stdout or "REG_DWORD" in stdout and "1" in stdout:
            lsa_ppl = True
    except Exception:
        pass

    try:
        # Check Credential Guard via WMI.
        result = await session.execute(
            'powershell -NoProfile -Command "'
            "(Get-CimInstance -ClassName Win32_DeviceGuard "
            "-Namespace root\\Microsoft\\Windows\\DeviceGuard "
            '-ErrorAction SilentlyContinue).SecurityServicesRunning"'
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        # SecurityServicesRunning contains 1 = Credential Guard, 2 = HVCI
        if "1" in stdout:
            cred_guard = True
    except Exception:
        pass

    # Fallback: registry check for Credential Guard.
    if not cred_guard:
        try:
            result = await session.execute(
                "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa "
                "/v LsaCfgFlags 2>nul"
            )
            stdout = result.stdout if hasattr(result, "stdout") else str(result)
            if "0x1" in stdout or "0x2" in stdout:
                cred_guard = True
        except Exception:
            pass

    return cred_guard, lsa_ppl


async def check_wdac_status(session: Any) -> bool:
    """Check if WDAC (Windows Defender Application Control) is enforcing.

    Args:
        session: Active session to the target.

    Returns:
        ``True`` if WDAC CI policy is enforcing.
    """
    try:
        result = await session.execute(
            'powershell -NoProfile -Command "'
            "(Get-CimInstance -ClassName Win32_DeviceGuard "
            "-Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ErrorAction SilentlyContinue)."
            'CodeIntegrityPolicyEnforcementStatus"'
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        stdout = stdout.strip()
        # 2 = Enforced, 1 = Audit
        return stdout == "2"
    except Exception as exc:
        logger.debug("WDAC check failed: %s", exc)
        return False


async def check_hvci_status(session: Any) -> bool:
    """Check if HVCI (Hypervisor-protected Code Integrity) is active.

    Args:
        session: Active session to the target.

    Returns:
        ``True`` if HVCI/VBS is active.
    """
    try:
        result = await session.execute(
            'powershell -NoProfile -Command "'
            "(Get-CimInstance -ClassName Win32_DeviceGuard "
            "-Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ErrorAction SilentlyContinue)."
            'VirtualizationBasedSecurityStatus"'
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        stdout = stdout.strip()
        # 2 = Running, 1 = Enabled (not running)
        return stdout == "2"
    except Exception:
        pass

    # Fallback: registry.
    try:
        result = await session.execute(
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard "
            "/v EnableVirtualizationBasedSecurity 2>nul"
        )
        stdout = result.stdout if hasattr(result, "stdout") else str(result)
        return "0x1" in stdout or "0x2" in stdout
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Aggregate function
# ---------------------------------------------------------------------------


async def get_defense_posture(session: Any) -> DefensePosture:
    """Run all defense checks and return an aggregated posture.

    This is the main entry point.  Each individual check is wrapped in
    error handling so a single failure does not prevent other checks.

    Args:
        session: Active session to the target.

    Returns:
        Populated :class:`DefensePosture`.
    """
    posture = DefensePosture()

    # EDR detection.
    try:
        posture.edr_products = await check_edr_presence(session)
    except Exception as exc:
        posture.errors.append(f"EDR check: {exc}")

    # ASR rules.
    try:
        enforcing, audit = await check_asr_rules(session)
        posture.asr_rules = enforcing
        posture.asr_audit_rules = audit
    except Exception as exc:
        posture.errors.append(f"ASR check: {exc}")

    # AppLocker.
    try:
        enabled, rules = await check_applocker_status(session)
        posture.applocker_enabled = enabled
        posture.applocker_rules = rules
    except Exception as exc:
        posture.errors.append(f"AppLocker check: {exc}")

    # CLM.
    try:
        posture.clm_enabled = await check_clm_status(session)
    except Exception as exc:
        posture.errors.append(f"CLM check: {exc}")

    # Credential Guard + LSA PPL.
    try:
        cg, ppl = await check_credential_guard(session)
        posture.credential_guard = cg
        posture.lsa_ppl = ppl
    except Exception as exc:
        posture.errors.append(f"Credential Guard check: {exc}")

    # WDAC.
    try:
        posture.wdac_enforced = await check_wdac_status(session)
    except Exception as exc:
        posture.errors.append(f"WDAC check: {exc}")

    # HVCI.
    try:
        posture.hvci_enabled = await check_hvci_status(session)
    except Exception as exc:
        posture.errors.append(f"HVCI check: {exc}")

    return posture
