"""
winxploit.modules.recon.defense - Security Defense Enumeration
==============================================================

Comprehensive detection and enumeration of all security products, policies,
and hardening configurations on a Windows target.  Covers Windows Defender,
firewall profiles, UAC settings, AppLocker, audit policy, Sysmon, PowerShell
logging, Credential Guard, and LSA protection.

MITRE ATT&CK: T1518.001 (Security Software Discovery)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
)
from winxploit.core.module_result import CheckResult, ModuleResult
from winxploit.utils.defense_check import (
    check_asr_rules,
    check_clm_status,
    check_edr_presence,
    check_hvci_status,
    check_wdac_status,
)
from winxploit.utils.locale import sanitize_command_arg


class DefenseEnumeration(BaseModule):
    """Enumerate security defenses, logging, and hardening on the target host.

    Probes Windows Defender configuration, firewall profile states, UAC
    settings, AppLocker policy, audit policy, Sysmon presence, PowerShell
    logging, Credential Guard, and LSA Protection (RunAsPPL).

    All checks use standard read-only commands and registry queries --
    nothing is modified on the target.
    """

    name = "recon/defense"
    description = "Enumerate security defenses, logging, and hardening configurations"
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1518/001/",
        "https://learn.microsoft.com/en-us/windows/security/",
    ]
    mitre_attack = ["T1518.001"]
    target_os = ["Windows 10", "Windows 11", "Windows Server 2016",
                 "Windows Server 2019", "Windows Server 2022"]
    required_privileges = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation events for reg.exe, netsh.exe, auditpol.exe, sc.exe"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # ------------------------------------------------------------------
    # Options
    # ------------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for this module."""
        self.register_option(
            name="CHECK_DEFENDER",
            description="Enumerate Windows Defender configuration",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_FIREWALL",
            description="Enumerate Windows Firewall profile states",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_UAC",
            description="Enumerate UAC settings",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_APPLOCKER",
            description="Enumerate AppLocker policy",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_AUDIT",
            description="Enumerate audit policy",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_SYSMON",
            description="Check for Sysmon presence and configuration",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_PS_LOGGING",
            description="Check PowerShell logging configuration",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_CREDENTIAL_GUARD",
            description="Check for Credential Guard / VSM",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_LSA_PROTECTION",
            description="Check for LSA Protection (RunAsPPL)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_EDR",
            description="Detect EDR/AV products via process and service signatures",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_WDAC",
            description="Check for Windows Defender Application Control (WDAC/CI)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_ASR",
            description="Check for Defender Attack Surface Reduction rules",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_HVCI",
            description="Check for HVCI / Virtualization Based Security",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ------------------------------------------------------------------
    # check()
    # ------------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Non-destructive probe to verify that defense enumeration is possible.

        Runs a simple ``whoami`` to confirm command execution works.
        """
        try:
            result = await session.execute("whoami")
            if result.return_code == 0 and result.stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Command execution confirmed; defense enumeration is possible.",
                )
            return CheckResult.not_vulnerable(
                details="Command execution returned unexpected results.",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Command execution failed: {exc}",
            )

    # ------------------------------------------------------------------
    # run()
    # ------------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute comprehensive security defense enumeration.

        Returns a :class:`ModuleResult` with both human-readable output and
        structured data covering all configured defense checks.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  SECURITY DEFENSE ENUMERATION")
        output_lines.append("=" * 70)

        try:
            # --- Windows Defender ---
            if self.get_option("CHECK_DEFENDER"):
                defender_data = await self._enum_defender(session)
                structured["defender_config"] = defender_data
                output_lines.append("")
                output_lines.extend(self._format_defender(defender_data))

            # --- Firewall ---
            if self.get_option("CHECK_FIREWALL"):
                firewall_data = await self._enum_firewall(session)
                structured["firewall_profiles"] = firewall_data
                output_lines.append("")
                output_lines.extend(self._format_firewall(firewall_data))

            # --- UAC ---
            if self.get_option("CHECK_UAC"):
                uac_data = await self._enum_uac(session)
                structured["uac_settings"] = uac_data
                output_lines.append("")
                output_lines.extend(self._format_uac(uac_data))

            # --- AppLocker ---
            if self.get_option("CHECK_APPLOCKER"):
                applocker_data = await self._enum_applocker(session)
                structured["applocker_status"] = applocker_data
                output_lines.append("")
                output_lines.extend(self._format_applocker(applocker_data))

            # --- Audit Policy ---
            if self.get_option("CHECK_AUDIT"):
                audit_data = await self._enum_audit_policy(session)
                structured["audit_policy"] = audit_data
                output_lines.append("")
                output_lines.extend(self._format_audit(audit_data))

            # --- Sysmon ---
            if self.get_option("CHECK_SYSMON"):
                sysmon_data = await self._enum_sysmon(session)
                structured["sysmon_config"] = sysmon_data
                output_lines.append("")
                output_lines.extend(self._format_sysmon(sysmon_data))

            # --- PowerShell Logging ---
            if self.get_option("CHECK_PS_LOGGING"):
                ps_data = await self._enum_ps_logging(session)
                structured["ps_logging"] = ps_data
                output_lines.append("")
                output_lines.extend(self._format_ps_logging(ps_data))

            # --- Credential Guard ---
            if self.get_option("CHECK_CREDENTIAL_GUARD"):
                cg_data = await self._enum_credential_guard(session)
                structured["credential_guard"] = cg_data
                output_lines.append("")
                output_lines.extend(self._format_credential_guard(cg_data))

            # --- LSA Protection ---
            if self.get_option("CHECK_LSA_PROTECTION"):
                lsa_data = await self._enum_lsa_protection(session)
                structured["lsa_protection"] = lsa_data
                output_lines.append("")
                output_lines.extend(self._format_lsa_protection(lsa_data))

            # --- EDR/AV Detection (via defense_check utility) ---
            if self.get_option("CHECK_EDR"):
                edr_products = await check_edr_presence(session)
                structured["edr_products"] = edr_products
                output_lines.append("")
                output_lines.extend(self._format_edr(edr_products))

            # --- WDAC (via defense_check utility) ---
            if self.get_option("CHECK_WDAC"):
                wdac_enforced = await check_wdac_status(session)
                structured["wdac_enforced"] = wdac_enforced
                output_lines.append("")
                output_lines.extend(self._format_wdac(wdac_enforced))

            # --- ASR Rules (via defense_check utility) ---
            if self.get_option("CHECK_ASR"):
                enforcing, audit_rules = await check_asr_rules(session)
                structured["asr_enforcing"] = enforcing
                structured["asr_audit"] = audit_rules
                output_lines.append("")
                output_lines.extend(self._format_asr(enforcing, audit_rules))

            # --- HVCI (via defense_check utility) ---
            if self.get_option("CHECK_HVCI"):
                hvci_active = await check_hvci_status(session)
                structured["hvci_active"] = hvci_active
                output_lines.append("")
                output_lines.extend(self._format_hvci(hvci_active))

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Defense enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("")
        output_lines.append("=" * 70)
        output_lines.append("  ENUMERATION COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1518.001"],
            start_time=start_time,
            end_time=end_time,
        )

    # ==================================================================
    # Enumeration helpers
    # ==================================================================

    # --- Windows Defender ----------------------------------------------

    async def _enum_defender(self, session: Any) -> dict[str, Any]:
        """Enumerate Windows Defender configuration via PowerShell and registry."""
        data: dict[str, Any] = {
            "present": False,
            "real_time_protection": None,
            "cloud_protection": None,
            "behavior_monitoring": None,
            "tamper_protection": None,
            "signature_version": None,
            "engine_version": None,
            "last_scan": None,
            "exclusions": [],
            "error": None,
        }

        # Try Get-MpComputerStatus first (provides most detail)
        status_cmd = (
            "powershell.exe -NoProfile -NonInteractive -Command "
            "\"try { Get-MpComputerStatus | Format-List * } catch { Write-Output 'ERROR: Defender not available' }\""
        )
        result = await session.execute(status_cmd)
        if result.return_code == 0 and result.stdout.strip() and "ERROR:" not in result.stdout:
            data["present"] = True
            parsed = self._parse_ps_format_list(result.stdout)

            data["real_time_protection"] = self._to_bool(parsed.get("RealTimeProtectionEnabled"))
            data["behavior_monitoring"] = self._to_bool(parsed.get("BehaviorMonitorEnabled"))
            data["signature_version"] = parsed.get("AntivirusSignatureVersion", "").strip() or None
            data["engine_version"] = parsed.get("AMEngineVersion", "").strip() or None
            data["last_scan"] = parsed.get("QuickScanEndTime", "").strip() or None
            # On-access protection is part of real-time protection.
            data["on_access_protection"] = self._to_bool(parsed.get("OnAccessProtectionEnabled"))
            data["ioav_protection"] = self._to_bool(parsed.get("IoavProtectionEnabled"))

        # Try Get-MpPreference for cloud / tamper / exclusions
        pref_cmd = (
            "powershell.exe -NoProfile -NonInteractive -Command "
            "\"try { Get-MpPreference | Format-List * } catch { Write-Output 'ERROR: Not available' }\""
        )
        pref_result = await session.execute(pref_cmd)
        if pref_result.return_code == 0 and pref_result.stdout.strip() and "ERROR:" not in pref_result.stdout:
            data["present"] = True
            pref = self._parse_ps_format_list(pref_result.stdout)

            data["cloud_protection"] = self._to_bool(pref.get("MAPSReporting"))
            if pref.get("MAPSReporting", "").strip() == "0":
                data["cloud_protection"] = False

            # Tamper protection via registry (MpPreference doesn't always expose it)
            data["tamper_protection"] = self._to_bool(pref.get("EnableControlledFolderAccess"))

            # Exclusion paths
            excl_paths = pref.get("ExclusionPath", "").strip()
            if excl_paths and excl_paths != "{}":
                data["exclusions"] = [
                    p.strip() for p in excl_paths.strip("{}").split(",") if p.strip()
                ]

        # Fallback: check Tamper Protection via registry
        tamper_cmd = (
            'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features" '
            '/v TamperProtection 2>nul'
        )
        tamper_result = await session.execute(tamper_cmd)
        if tamper_result.return_code == 0 and tamper_result.stdout.strip():
            match = re.search(r"TamperProtection\s+REG_DWORD\s+0x([0-9a-fA-F]+)", tamper_result.stdout)
            if match:
                val = int(match.group(1), 16)
                data["tamper_protection"] = val == 5  # 5 = enabled

        # Fallback: check if Defender service is running
        if not data["present"]:
            svc_result = await session.execute("sc query WinDefend 2>nul")
            if svc_result.return_code == 0 and "RUNNING" in svc_result.stdout.upper():
                data["present"] = True

        return data

    # --- Firewall -------------------------------------------------------

    async def _enum_firewall(self, session: Any) -> list[dict[str, Any]]:
        """Enumerate Windows Firewall profiles using netsh."""
        profiles: list[dict[str, Any]] = []

        result = await session.execute("netsh advfirewall show allprofiles")
        if result.return_code != 0 or not result.stdout.strip():
            return profiles

        current_profile: dict[str, Any] = {}
        current_name = ""

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("---"):
                continue

            # Detect profile header
            profile_match = re.match(r"^(Domain|Private|Public)\s+Profile\s+Settings", line, re.IGNORECASE)
            if profile_match:
                if current_name and current_profile:
                    profiles.append(current_profile)
                current_name = profile_match.group(1).lower()
                current_profile = {"name": current_name}
                continue

            # Detect "Ok." footer
            if line.lower() == "ok.":
                continue

            # Parse key-value pairs
            if current_name:
                parts = line.split(None, 1)
                if len(parts) == 2:
                    key, value = parts
                    key_lower = key.lower().rstrip(":")
                    if key_lower == "state":
                        current_profile["state"] = value.strip()
                        current_profile["enabled"] = value.strip().lower() == "on"
                    elif key_lower == "firewallpolicy" or key_lower == "firewall" and "policy" in line.lower():
                        current_profile["policy"] = value.strip()
                    elif "inbound" in key_lower:
                        current_profile["inbound_default"] = value.strip()
                    elif "outbound" in key_lower:
                        current_profile["outbound_default"] = value.strip()
                    elif "notification" in key_lower:
                        current_profile["notification"] = value.strip()
                    elif "log" in key_lower:
                        current_profile.setdefault("logging", {})[key_lower] = value.strip()

        # Push the last profile
        if current_name and current_profile:
            profiles.append(current_profile)

        return profiles

    # --- UAC ------------------------------------------------------------

    async def _enum_uac(self, session: Any) -> dict[str, Any]:
        """Enumerate UAC settings from the registry."""
        data: dict[str, Any] = {
            "enabled": None,
            "consent_prompt_behavior_admin": None,
            "consent_prompt_behavior_user": None,
            "filter_administrator_token": None,
            "enable_installer_detection": None,
            "prompt_on_secure_desktop": None,
            "enable_virtualization": None,
            "level_description": "Unknown",
        }

        reg_path = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        values_to_query = [
            ("EnableLUA", "enabled"),
            ("ConsentPromptBehaviorAdmin", "consent_prompt_behavior_admin"),
            ("ConsentPromptBehaviorUser", "consent_prompt_behavior_user"),
            ("FilterAdministratorToken", "filter_administrator_token"),
            ("EnableInstallerDetection", "enable_installer_detection"),
            ("PromptOnSecureDesktop", "prompt_on_secure_desktop"),
            ("EnableVirtualization", "enable_virtualization"),
        ]

        for reg_value, key_name in values_to_query:
            cmd = f'reg query "{reg_path}" /v {reg_value} 2>nul'
            result = await session.execute(cmd)
            if result.return_code == 0 and result.stdout.strip():
                match = re.search(
                    rf"{re.escape(reg_value)}\s+REG_DWORD\s+0x([0-9a-fA-F]+)",
                    result.stdout,
                )
                if match:
                    data[key_name] = int(match.group(1), 16)

        # Interpret UAC level
        if data["enabled"] is not None:
            if data["enabled"] == 0:
                data["level_description"] = "UAC is DISABLED"
            else:
                cpba = data["consent_prompt_behavior_admin"]
                posd = data["prompt_on_secure_desktop"]
                if cpba == 0:
                    data["level_description"] = "Never notify (admin auto-elevate, no prompt)"
                elif cpba == 5 and posd == 0:
                    data["level_description"] = "Notify only when apps try to make changes (no desktop dimming)"
                elif cpba == 5 and posd == 1:
                    data["level_description"] = "Notify only when apps try to make changes (default)"
                elif cpba == 2 and posd == 1:
                    data["level_description"] = "Always notify (highest level)"
                elif cpba == 1:
                    data["level_description"] = "Prompt for credentials on secure desktop"
                else:
                    data["level_description"] = f"Custom (ConsentPromptBehaviorAdmin={cpba})"

        return data

    # --- AppLocker ------------------------------------------------------

    async def _enum_applocker(self, session: Any) -> dict[str, Any]:
        """Enumerate AppLocker policy via PowerShell and registry."""
        data: dict[str, Any] = {
            "present": False,
            "service_running": False,
            "rule_collections": {},
            "error": None,
        }

        # Check if AppIDSvc service is running (required for AppLocker)
        svc_result = await session.execute("sc query AppIDSvc 2>nul")
        if svc_result.return_code == 0 and "RUNNING" in svc_result.stdout.upper():
            data["service_running"] = True

        # Try PowerShell Get-AppLockerPolicy
        ps_cmd = (
            "powershell.exe -NoProfile -NonInteractive -Command "
            "\"try { $p = Get-AppLockerPolicy -Effective -ErrorAction Stop; "
            "$p.RuleCollections | ForEach-Object { "
            "Write-Output (\\\"Collection: \\\" + $_.RuleCollectionType + \\\" Count: \\\" + $_.Count) "
            "} } catch { Write-Output ('ERROR: ' + $_.Exception.Message) }\""
        )
        ps_result = await session.execute(ps_cmd)
        if ps_result.return_code == 0 and ps_result.stdout.strip():
            if "ERROR:" not in ps_result.stdout:
                data["present"] = True
                for line in ps_result.stdout.splitlines():
                    line = line.strip()
                    coll_match = re.match(r"Collection:\s*(\S+)\s+Count:\s*(\d+)", line)
                    if coll_match:
                        coll_type = coll_match.group(1)
                        count = int(coll_match.group(2))
                        data["rule_collections"][coll_type] = count
            else:
                data["error"] = ps_result.stdout.strip()

        # Fallback: check registry for AppLocker policies
        if not data["present"]:
            reg_path = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2"
            reg_result = await session.execute(f'reg query "{reg_path}" 2>nul')
            if reg_result.return_code == 0 and reg_result.stdout.strip():
                data["present"] = True
                for sub_line in reg_result.stdout.splitlines():
                    sub_line = sub_line.strip()
                    if sub_line.startswith("HKEY_LOCAL_MACHINE") and "SrpV2\\" in sub_line:
                        collection_name = sub_line.rsplit("\\", 1)[-1]
                        if collection_name and collection_name != "SrpV2":
                            data["rule_collections"][collection_name] = -1  # -1 = present but count unknown

        return data

    # --- Audit Policy ---------------------------------------------------

    async def _enum_audit_policy(self, session: Any) -> dict[str, Any]:
        """Enumerate audit policy using auditpol."""
        data: dict[str, Any] = {
            "categories": {},
            "error": None,
        }

        result = await session.execute("auditpol /get /category:* 2>nul")
        if result.return_code != 0 or not result.stdout.strip():
            data["error"] = "Failed to query audit policy (insufficient privileges or command not found)"
            return data

        current_category = ""
        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Skip header lines
            if line.lower().startswith("system audit policy") or line.lower().startswith("machine name"):
                continue

            # Category headers have no leading spaces and no setting value
            # Subcategories are indented with two spaces
            if not raw_line.startswith("  ") and not raw_line.startswith("\t"):
                # This is a category header
                current_category = line
                data["categories"][current_category] = {}
            else:
                # This is a subcategory with setting
                parts = line.rsplit("  ", 1)
                if len(parts) == 2:
                    subcategory = parts[0].strip()
                    setting = parts[1].strip()
                    if current_category and subcategory:
                        data["categories"][current_category][subcategory] = setting

        return data

    # --- Sysmon ---------------------------------------------------------

    async def _enum_sysmon(self, session: Any) -> dict[str, Any]:
        """Check for Sysmon service/driver presence and configuration."""
        data: dict[str, Any] = {
            "installed": False,
            "service_running": False,
            "service_name": None,
            "driver_loaded": False,
            "config_hash": None,
            "schema_version": None,
            "error": None,
        }

        # Check for Sysmon or Sysmon64 service
        for svc_name in ("Sysmon", "Sysmon64"):
            svc_result = await session.execute(f"sc query {svc_name} 2>nul")
            if svc_result.return_code == 0 and svc_result.stdout.strip():
                if "service_name" in svc_result.stdout.lower() or "state" in svc_result.stdout.lower():
                    data["installed"] = True
                    data["service_name"] = svc_name
                    if "RUNNING" in svc_result.stdout.upper():
                        data["service_running"] = True
                    break

        # Check for Sysmon driver
        for drv_name in ("SysmonDrv", "Sysmon64Drv"):
            drv_result = await session.execute(f"sc query {drv_name} 2>nul")
            if drv_result.return_code == 0 and "RUNNING" in drv_result.stdout.upper():
                data["driver_loaded"] = True
                break

        # Try to get Sysmon config hash from registry
        if data["installed"]:
            svc_for_reg = data["service_name"] or "Sysmon"
            reg_cmd = f'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc_for_reg}\\Parameters" 2>nul'
            reg_result = await session.execute(reg_cmd)
            if reg_result.return_code == 0 and reg_result.stdout.strip():
                hash_match = re.search(r"ConfigHash\s+REG_\w+\s+(.+)", reg_result.stdout)
                if hash_match:
                    data["config_hash"] = hash_match.group(1).strip()

                schema_match = re.search(r"SchemaVersion\s+REG_\w+\s+(.+)", reg_result.stdout)
                if schema_match:
                    data["schema_version"] = schema_match.group(1).strip()

        return data

    # --- PowerShell Logging ---------------------------------------------

    async def _enum_ps_logging(self, session: Any) -> dict[str, Any]:
        """Check PowerShell logging configuration from registry."""
        data: dict[str, Any] = {
            "script_block_logging": False,
            "script_block_invocation_logging": False,
            "module_logging": False,
            "module_names": [],
            "transcription": False,
            "transcription_directory": None,
            "transcription_include_invocation_header": False,
        }

        # ScriptBlock logging
        sb_cmd = (
            'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" 2>nul'
        )
        sb_result = await session.execute(sb_cmd)
        if sb_result.return_code == 0 and sb_result.stdout.strip():
            enable_match = re.search(r"EnableScriptBlockLogging\s+REG_DWORD\s+0x([0-9a-fA-F]+)", sb_result.stdout)
            if enable_match and int(enable_match.group(1), 16) == 1:
                data["script_block_logging"] = True

            inv_match = re.search(
                r"EnableScriptBlockInvocationLogging\s+REG_DWORD\s+0x([0-9a-fA-F]+)", sb_result.stdout
            )
            if inv_match and int(inv_match.group(1), 16) == 1:
                data["script_block_invocation_logging"] = True

        # Module logging
        ml_cmd = (
            'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging" 2>nul'
        )
        ml_result = await session.execute(ml_cmd)
        if ml_result.return_code == 0 and ml_result.stdout.strip():
            enable_match = re.search(r"EnableModuleLogging\s+REG_DWORD\s+0x([0-9a-fA-F]+)", ml_result.stdout)
            if enable_match and int(enable_match.group(1), 16) == 1:
                data["module_logging"] = True

        # Module names for module logging
        mn_cmd = (
            'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames" 2>nul'
        )
        mn_result = await session.execute(mn_cmd)
        if mn_result.return_code == 0 and mn_result.stdout.strip():
            for line in mn_result.stdout.splitlines():
                line = line.strip()
                if line and not line.startswith("HKEY_") and "REG_SZ" in line:
                    parts = line.split("REG_SZ", 1)
                    if len(parts) == 2:
                        module_name = parts[1].strip()
                        if module_name:
                            data["module_names"].append(module_name)

        # Transcription
        tr_cmd = (
            'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription" 2>nul'
        )
        tr_result = await session.execute(tr_cmd)
        if tr_result.return_code == 0 and tr_result.stdout.strip():
            enable_match = re.search(r"EnableTranscripting\s+REG_DWORD\s+0x([0-9a-fA-F]+)", tr_result.stdout)
            if enable_match and int(enable_match.group(1), 16) == 1:
                data["transcription"] = True

            dir_match = re.search(r"OutputDirectory\s+REG_SZ\s+(.+)", tr_result.stdout)
            if dir_match:
                data["transcription_directory"] = dir_match.group(1).strip()

            inv_match = re.search(
                r"EnableInvocationHeader\s+REG_DWORD\s+0x([0-9a-fA-F]+)", tr_result.stdout
            )
            if inv_match and int(inv_match.group(1), 16) == 1:
                data["transcription_include_invocation_header"] = True

        return data

    # --- Credential Guard -----------------------------------------------

    async def _enum_credential_guard(self, session: Any) -> dict[str, Any]:
        """Check for Credential Guard (Virtualization Based Security)."""
        data: dict[str, Any] = {
            "vbs_enabled": False,
            "credential_guard_configured": False,
            "credential_guard_running": False,
            "uefi_lock": False,
            "error": None,
        }

        # Registry check for Device Guard / Credential Guard configuration
        dg_cmd = (
            'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard" '
            '/v EnableVirtualizationBasedSecurity 2>nul'
        )
        dg_result = await session.execute(dg_cmd)
        if dg_result.return_code == 0 and dg_result.stdout.strip():
            match = re.search(
                r"EnableVirtualizationBasedSecurity\s+REG_DWORD\s+0x([0-9a-fA-F]+)",
                dg_result.stdout,
            )
            if match and int(match.group(1), 16) == 1:
                data["vbs_enabled"] = True

        # Check if Credential Guard is configured
        lsa_cfg_cmd = (
            'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard" '
            '/v LsaCfgFlags 2>nul'
        )
        lsa_cfg_result = await session.execute(lsa_cfg_cmd)
        if lsa_cfg_result.return_code == 0 and lsa_cfg_result.stdout.strip():
            match = re.search(
                r"LsaCfgFlags\s+REG_DWORD\s+0x([0-9a-fA-F]+)",
                lsa_cfg_result.stdout,
            )
            if match:
                val = int(match.group(1), 16)
                if val >= 1:
                    data["credential_guard_configured"] = True
                if val == 1:
                    data["uefi_lock"] = True  # 1 = Enabled with UEFI lock

        # WMI check for running VBS / Credential Guard
        wmi_cmd = (
            "powershell.exe -NoProfile -NonInteractive -Command "
            "\"try { $vbs = Get-CimInstance -ClassName Win32_DeviceGuard "
            "-Namespace root/Microsoft/Windows/DeviceGuard -ErrorAction Stop; "
            "Write-Output ('VBS_Status:' + $vbs.VirtualizationBasedSecurityStatus); "
            "Write-Output ('SecurityServices:' + ($vbs.SecurityServicesRunning -join ',')) "
            "} catch { Write-Output ('ERROR: ' + $_.Exception.Message) }\""
        )
        wmi_result = await session.execute(wmi_cmd)
        if wmi_result.return_code == 0 and wmi_result.stdout.strip() and "ERROR:" not in wmi_result.stdout:
            for line in wmi_result.stdout.splitlines():
                line = line.strip()
                if line.startswith("VBS_Status:"):
                    try:
                        status = int(line.split(":", 1)[1].strip())
                        if status == 2:
                            data["vbs_enabled"] = True
                    except (ValueError, IndexError):
                        pass
                elif line.startswith("SecurityServices:"):
                    services_str = line.split(":", 1)[1].strip()
                    if services_str:
                        services = [s.strip() for s in services_str.split(",") if s.strip()]
                        # Service 1 = Credential Guard
                        if "1" in services:
                            data["credential_guard_running"] = True

        return data

    # --- LSA Protection (RunAsPPL) --------------------------------------

    async def _enum_lsa_protection(self, session: Any) -> dict[str, Any]:
        """Check for LSA Protection (RunAsPPL)."""
        data: dict[str, Any] = {
            "run_as_ppl": False,
            "run_as_ppl_value": None,
            "error": None,
        }

        cmd = (
            'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" '
            '/v RunAsPPL 2>nul'
        )
        result = await session.execute(cmd)
        if result.return_code == 0 and result.stdout.strip():
            match = re.search(
                r"RunAsPPL\s+REG_DWORD\s+0x([0-9a-fA-F]+)",
                result.stdout,
            )
            if match:
                val = int(match.group(1), 16)
                data["run_as_ppl_value"] = val
                data["run_as_ppl"] = val >= 1
        else:
            # Key not present means PPL is not configured
            data["run_as_ppl"] = False

        return data

    # ==================================================================
    # Parsing utilities
    # ==================================================================

    @staticmethod
    def _parse_ps_format_list(output: str) -> dict[str, str]:
        """Parse PowerShell ``Format-List`` output into a dictionary.

        Handles multi-line values by detecting continuation lines that
        do not contain a colon near the start.
        """
        result: dict[str, str] = {}
        current_key = ""
        current_val = ""

        for line in output.splitlines():
            # Format-List lines look like: KeyName : Value
            match = re.match(r"^(\S[\w\s]*?)\s*:\s*(.*)", line)
            if match:
                if current_key:
                    result[current_key] = current_val.strip()
                current_key = match.group(1).strip()
                current_val = match.group(2)
            elif current_key:
                # Continuation line
                current_val += " " + line.strip()

        if current_key:
            result[current_key] = current_val.strip()

        return result

    @staticmethod
    def _to_bool(value: Any) -> bool | None:
        """Convert a string value to a boolean, or return None if unparseable."""
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if s in ("true", "1", "yes", "enabled"):
            return True
        if s in ("false", "0", "no", "disabled", ""):
            return False
        return None

    # ==================================================================
    # Formatting helpers (human-readable output)
    # ==================================================================

    @staticmethod
    def _format_defender(data: dict[str, Any]) -> list[str]:
        lines = ["[*] WINDOWS DEFENDER", "-" * 40]
        if not data.get("present"):
            lines.append("    Status: Not present or not accessible")
            return lines
        lines.append("    Present:              Yes")
        lines.append(f"    Real-time Protection: {data.get('real_time_protection', 'Unknown')}")
        lines.append(f"    Cloud Protection:     {data.get('cloud_protection', 'Unknown')}")
        lines.append(f"    Behavior Monitoring:  {data.get('behavior_monitoring', 'Unknown')}")
        lines.append(f"    Tamper Protection:    {data.get('tamper_protection', 'Unknown')}")
        lines.append(f"    Signature Version:    {data.get('signature_version', 'Unknown')}")
        lines.append(f"    Engine Version:       {data.get('engine_version', 'Unknown')}")
        lines.append(f"    Last Scan:            {data.get('last_scan', 'Unknown')}")
        if data.get("exclusions"):
            lines.append("    Exclusions:")
            for excl in data["exclusions"]:
                lines.append(f"      - {excl}")
        return lines

    @staticmethod
    def _format_firewall(profiles: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] WINDOWS FIREWALL", "-" * 40]
        if not profiles:
            lines.append("    Could not enumerate firewall profiles")
            return lines
        for p in profiles:
            state = "ENABLED" if p.get("enabled") else "DISABLED"
            lines.append(f"    {p.get('name', 'Unknown').upper()} Profile: {state}")
            if p.get("policy"):
                lines.append(f"      Policy:   {p['policy']}")
            if p.get("inbound_default"):
                lines.append(f"      Inbound:  {p['inbound_default']}")
            if p.get("outbound_default"):
                lines.append(f"      Outbound: {p['outbound_default']}")
        return lines

    @staticmethod
    def _format_uac(data: dict[str, Any]) -> list[str]:
        lines = ["[*] USER ACCOUNT CONTROL (UAC)", "-" * 40]
        enabled_str = "ENABLED" if data.get("enabled", 0) else "DISABLED"
        lines.append(f"    EnableLUA:                    {enabled_str} ({data.get('enabled')})")
        lines.append(f"    ConsentPromptBehaviorAdmin:   {data.get('consent_prompt_behavior_admin')}")
        lines.append(f"    ConsentPromptBehaviorUser:    {data.get('consent_prompt_behavior_user')}")
        lines.append(f"    FilterAdministratorToken:     {data.get('filter_administrator_token')}")
        lines.append(f"    PromptOnSecureDesktop:        {data.get('prompt_on_secure_desktop')}")
        lines.append(f"    EnableVirtualization:         {data.get('enable_virtualization')}")
        lines.append(f"    Level:                        {data.get('level_description', 'Unknown')}")
        return lines

    @staticmethod
    def _format_applocker(data: dict[str, Any]) -> list[str]:
        lines = ["[*] APPLOCKER", "-" * 40]
        if not data.get("present"):
            lines.append("    Status: Not configured")
            return lines
        lines.append("    Present:          Yes")
        lines.append(f"    AppIDSvc Running: {data.get('service_running')}")
        if data.get("rule_collections"):
            lines.append("    Rule Collections:")
            for coll, count in data["rule_collections"].items():
                count_str = str(count) if count >= 0 else "present (count unknown)"
                lines.append(f"      - {coll}: {count_str} rules")
        return lines

    @staticmethod
    def _format_audit(data: dict[str, Any]) -> list[str]:
        lines = ["[*] AUDIT POLICY", "-" * 40]
        if data.get("error"):
            lines.append(f"    Error: {data['error']}")
            return lines
        for category, subcategories in data.get("categories", {}).items():
            lines.append(f"    {category}:")
            for sub, setting in subcategories.items():
                marker = "+" if "success" in setting.lower() or "failure" in setting.lower() else " "
                if setting.lower().strip() in ("no auditing", "not configured"):
                    marker = "-"
                lines.append(f"      [{marker}] {sub}: {setting}")
        return lines

    @staticmethod
    def _format_sysmon(data: dict[str, Any]) -> list[str]:
        lines = ["[*] SYSMON", "-" * 40]
        if not data.get("installed"):
            lines.append("    Status: Not installed")
            return lines
        lines.append("    Installed:       Yes")
        lines.append(f"    Service:         {data.get('service_name', 'Unknown')}")
        lines.append(f"    Service Running: {data.get('service_running')}")
        lines.append(f"    Driver Loaded:   {data.get('driver_loaded')}")
        if data.get("config_hash"):
            lines.append(f"    Config Hash:     {data['config_hash']}")
        if data.get("schema_version"):
            lines.append(f"    Schema Version:  {data['schema_version']}")
        return lines

    @staticmethod
    def _format_ps_logging(data: dict[str, Any]) -> list[str]:
        lines = ["[*] POWERSHELL LOGGING", "-" * 40]
        lines.append(f"    ScriptBlock Logging:    {'ENABLED' if data.get('script_block_logging') else 'Disabled'}")
        lines.append(f"    Invocation Logging:     {'ENABLED' if data.get('script_block_invocation_logging') else 'Disabled'}")
        lines.append(f"    Module Logging:         {'ENABLED' if data.get('module_logging') else 'Disabled'}")
        if data.get("module_names"):
            lines.append(f"    Logged Modules:         {', '.join(data['module_names'])}")
        lines.append(f"    Transcription:          {'ENABLED' if data.get('transcription') else 'Disabled'}")
        if data.get("transcription_directory"):
            lines.append(f"    Transcription Dir:      {data['transcription_directory']}")
        return lines

    @staticmethod
    def _format_credential_guard(data: dict[str, Any]) -> list[str]:
        lines = ["[*] CREDENTIAL GUARD", "-" * 40]
        lines.append(f"    VBS Enabled:             {'Yes' if data.get('vbs_enabled') else 'No'}")
        lines.append(f"    Credential Guard Config: {'Yes' if data.get('credential_guard_configured') else 'No'}")
        lines.append(f"    Credential Guard Active: {'RUNNING' if data.get('credential_guard_running') else 'Not running'}")
        lines.append(f"    UEFI Lock:               {'Yes' if data.get('uefi_lock') else 'No'}")
        return lines

    @staticmethod
    def _format_lsa_protection(data: dict[str, Any]) -> list[str]:
        lines = ["[*] LSA PROTECTION (RunAsPPL)", "-" * 40]
        if data.get("run_as_ppl"):
            lines.append(f"    RunAsPPL: ENABLED (value={data.get('run_as_ppl_value')})")
            lines.append("    [!] LSASS is protected -- direct memory access will fail")
        else:
            lines.append("    RunAsPPL: Disabled")
        return lines

    @staticmethod
    def _format_edr(products: list[str]) -> list[str]:
        lines = ["[*] EDR / AV PRODUCTS", "-" * 40]
        if not products:
            lines.append("    No EDR/AV products detected via process/service signatures")
        else:
            lines.append(f"    Detected products ({len(products)}):")
            for product in products:
                lines.append(f"      [!] {product}")
        return lines

    @staticmethod
    def _format_wdac(enforced: bool) -> list[str]:
        lines = ["[*] WDAC (Windows Defender Application Control)", "-" * 40]
        if enforced:
            lines.append("    WDAC CI Policy: ENFORCING")
            lines.append("    [!] Code integrity policy active -- unsigned code will be blocked")
        else:
            lines.append("    WDAC CI Policy: Not enforcing or not configured")
        return lines

    @staticmethod
    def _format_asr(enforcing: dict[str, str], audit: dict[str, str]) -> list[str]:
        lines = ["[*] DEFENDER ASR RULES", "-" * 40]
        if not enforcing and not audit:
            lines.append("    No ASR rules detected")
            return lines
        if enforcing:
            lines.append(f"    Enforcing rules ({len(enforcing)}):")
            for guid, desc in enforcing.items():
                lines.append(f"      [!] {desc}")
                lines.append(f"          GUID: {guid}")
        if audit:
            lines.append(f"    Audit-only rules ({len(audit)}):")
            for guid, desc in audit.items():
                lines.append(f"      [~] {desc}")
                lines.append(f"          GUID: {guid}")
        return lines

    @staticmethod
    def _format_hvci(active: bool) -> list[str]:
        lines = ["[*] HVCI (Hypervisor Code Integrity)", "-" * 40]
        if active:
            lines.append("    HVCI/VBS: ACTIVE")
            lines.append("    [!] Kernel code integrity enforced -- driver exploits may fail")
        else:
            lines.append("    HVCI/VBS: Not active")
        return lines
