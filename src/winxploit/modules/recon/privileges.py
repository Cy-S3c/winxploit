"""
winxploit.modules.recon.privileges - Token Privilege Enumeration
================================================================

Enumerates the current access-token privileges and maps exploitable
privileges to known escalation techniques.  The output is consumed by
the attack-graph engine to automatically suggest or chain escalation
modules.

Exploitable privilege mapping:

+------------------------------------+---------------------------------------+
| Privilege                          | Technique(s)                          |
+====================================+=======================================+
| SeImpersonatePrivilege             | Potato family (GodPotato, etc.)       |
| SeAssignPrimaryTokenPrivilege      | Potato family                         |
| SeDebugPrivilege                   | Process injection, LSASS access       |
| SeBackupPrivilege                  | SAM/SYSTEM hive copy                  |
| SeRestorePrivilege                 | DLL overwrite, registry modification  |
| SeLoadDriverPrivilege              | Bring Your Own Vulnerable Driver      |
| SeTakeOwnershipPrivilege           | ACL abuse (take ownership + modify)   |
| SeManageVolumePrivilege            | Raw disk access, arbitrary write      |
+------------------------------------+---------------------------------------+

MITRE ATT&CK: T1033 (System Owner/User Discovery)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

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
from winxploit.utils.locale import parse_whoami_priv, sanitize_command_arg

# ---------------------------------------------------------------------------
# Privilege -> Escalation technique mapping
# ---------------------------------------------------------------------------

EXPLOITABLE_PRIVILEGES: dict[str, dict[str, Any]] = {
    "SeImpersonatePrivilege": {
        "techniques": [
            "GodPotato",
            "JuicyPotatoNG",
            "PrintSpoofer",
            "RoguePotato",
            "SweetPotato",
            "EfsPotato",
        ],
        "description": (
            "Allows impersonation of any token the process can obtain. "
            "Exploitable via the Potato family of tools to escalate from "
            "service accounts (e.g. IIS APPPOOL, NETWORK SERVICE) to SYSTEM."
        ),
        "risk": "critical",
        "modules": [
            "escalate/potato/godpotato",
            "escalate/potato/juicypotatong",
            "escalate/potato/printspoofer",
        ],
        "mitre": ["T1134.001"],
    },
    "SeAssignPrimaryTokenPrivilege": {
        "techniques": [
            "GodPotato",
            "JuicyPotatoNG",
            "Token manipulation",
        ],
        "description": (
            "Allows assigning a primary token to a new process. "
            "Combined with SeImpersonatePrivilege or alone, enables "
            "Potato-family escalation."
        ),
        "risk": "critical",
        "modules": [
            "escalate/potato/godpotato",
            "escalate/token/assign_primary",
        ],
        "mitre": ["T1134.001"],
    },
    "SeDebugPrivilege": {
        "techniques": [
            "Process injection into SYSTEM processes",
            "LSASS memory access (credential dumping)",
            "Parent PID spoofing",
        ],
        "description": (
            "Allows debugging any process on the system, including SYSTEM-level "
            "processes.  This enables process injection, LSASS credential "
            "dumping, and parent-PID spoofing for token theft."
        ),
        "risk": "critical",
        "modules": [
            "escalate/token/debug_injection",
            "harvest/lsass/minidump",
            "harvest/lsass/comsvcs",
        ],
        "mitre": ["T1055", "T1003.001"],
    },
    "SeBackupPrivilege": {
        "techniques": [
            "SAM/SYSTEM/SECURITY hive extraction",
            "Arbitrary file read (backup semantics)",
            "NTDS.dit copy on domain controllers",
        ],
        "description": (
            "Grants read access to any file on the system regardless of ACLs "
            "using backup semantics.  Enables extraction of SAM/SYSTEM hives "
            "for offline cracking or NTDS.dit for domain credential harvest."
        ),
        "risk": "high",
        "modules": [
            "harvest/hives/sam_system",
            "harvest/ntds/copy",
        ],
        "mitre": ["T1003.002", "T1003.003"],
    },
    "SeRestorePrivilege": {
        "techniques": [
            "DLL overwrite (service binary hijack)",
            "Registry key modification",
            "Arbitrary file write (restore semantics)",
        ],
        "description": (
            "Grants write access to any file on the system regardless of ACLs "
            "using restore semantics.  Enables overwriting service binaries, "
            "DLLs, or registry hives to achieve code execution as SYSTEM."
        ),
        "risk": "high",
        "modules": [
            "escalate/service/binary_replace",
        ],
        "mitre": ["T1574.001"],
    },
    "SeLoadDriverPrivilege": {
        "techniques": [
            "Bring Your Own Vulnerable Driver (BYOVD)",
            "Load a vulnerable signed driver to gain kernel R/W",
        ],
        "description": (
            "Allows loading kernel-mode drivers.  By loading a known-vulnerable "
            "signed driver, an attacker can achieve arbitrary kernel read/write "
            "to escalate to SYSTEM or disable security software."
        ),
        "risk": "critical",
        "modules": [
            "escalate/kernel/byovd",
        ],
        "mitre": ["T1068", "T1014"],
    },
    "SeTakeOwnershipPrivilege": {
        "techniques": [
            "Take ownership of protected files/registry keys",
            "ACL abuse chain: TakeOwnership -> modify DACL -> full control",
        ],
        "description": (
            "Allows taking ownership of any securable object (files, registry "
            "keys, services, etc.).  After taking ownership, the DACL can be "
            "modified to grant full control, enabling binary replacement or "
            "registry-based escalation."
        ),
        "risk": "high",
        "modules": [
            "escalate/registry/acl_abuse",
        ],
        "mitre": ["T1222.001"],
    },
    "SeManageVolumePrivilege": {
        "techniques": [
            "Raw disk access bypass",
            "Arbitrary file write via volume manipulation",
            "CVE-2021-36934 (HiveNightmare/SeriousSAM) amplification",
        ],
        "description": (
            "Allows management of volumes including raw disk operations.  "
            "Can be abused to directly access disk sectors, bypassing "
            "filesystem ACLs, or to manipulate volume shadow copies."
        ),
        "risk": "high",
        "modules": [
            "escalate/disk/manage_volume",
        ],
        "mitre": ["T1006"],
    },
    "SeDelegateSessionUserImpersonatePrivilege": {
        "techniques": [
            "Session user impersonation",
            "Token theft via session delegation",
        ],
        "description": (
            "Allows impersonation of other users in the same session.  "
            "Can be abused in terminal server / RDS environments to "
            "impersonate other logged-in users and access their tokens."
        ),
        "risk": "medium",
        "modules": [
            "escalate/token/session_impersonate",
        ],
        "mitre": ["T1134.001"],
    },
    "SeIncreaseBasePriorityPrivilege": {
        "techniques": [
            "Process priority manipulation",
            "Denial of service via priority starvation",
        ],
        "description": (
            "Allows increasing the base priority of processes.  While not "
            "directly exploitable for code execution, it can be used in "
            "conjunction with other techniques or to starve security "
            "processes of CPU time."
        ),
        "risk": "low",
        "modules": [],
        "mitre": ["T1489"],
    },
    "SeCreateTokenPrivilege": {
        "techniques": [
            "Arbitrary token creation",
            "Forge any token with desired privileges and group membership",
        ],
        "description": (
            "Allows creation of arbitrary access tokens.  This is extremely "
            "rare outside of SYSTEM context but if present allows forging "
            "tokens with any privileges and group memberships."
        ),
        "risk": "critical",
        "modules": [
            "escalate/token/create_token",
        ],
        "mitre": ["T1134.001"],
    },
    "SeTcbPrivilege": {
        "techniques": [
            "Act as part of the operating system",
            "Arbitrary token manipulation",
            "Create logon sessions with any SID",
        ],
        "description": (
            "Identifies the holder as part of the trusted computer base.  "
            "Enables calling LogonUser with any credentials and creating "
            "logon sessions with arbitrary security contexts."
        ),
        "risk": "critical",
        "modules": [],
        "mitre": ["T1134"],
    },
}


class Privileges(BaseModule):
    """Enumerate the current process token's privileges and identify
    exploitable privileges with mappings to specific escalation techniques
    and Winxploit modules.
    """

    # -- Module metadata ----------------------------------------------------

    name = "recon/privileges"
    description = (
        "Enumerate token privileges and map exploitable ones to "
        "escalation techniques (Potato, BYOVD, ACL abuse, etc.)"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1033/",
        "https://github.com/gtworek/Priv2Admin",
        "https://book.hacktricks.xyz/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens",
    ]
    mitre_attack = ["T1033"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation (whoami)"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        self.register_option(
            name="TARGET",
            description="Target host (informational; execution uses the session)",
            option_type=OptionType.ADDRESS,
            required=False,
        )
        self.register_option(
            name="INCLUDE_DISABLED",
            description="Include disabled privileges in analysis",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Check that ``whoami /priv`` produces output."""
        try:
            stdout, _, rc = await self._exec(session, "whoami /priv")
            if rc == 0 and stdout.strip() and "Privilege" in stdout:
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Token privilege enumeration is available",
                )
            return CheckResult.not_vulnerable(
                details="whoami /priv did not return expected output",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(details=f"Check failed: {exc}")

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate privileges and map exploitable ones to techniques."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  WINXPLOIT TOKEN PRIVILEGE ANALYSIS")
        output_lines.append("=" * 70)
        output_lines.append("")

        try:
            # Execute whoami /priv
            stdout, stderr, rc = await self._exec(session, "whoami /priv")
            if rc != 0 or not stdout.strip():
                return ModuleResult.failure(
                    error=f"whoami /priv failed (rc={rc}): {stderr}",
                )

            # Parse all privileges
            all_privileges = self._parse_privileges(stdout)
            structured["all_privileges"] = all_privileges

            enabled_privs = [p for p in all_privileges if p["state"].lower() == "enabled"]
            disabled_privs = [p for p in all_privileges if p["state"].lower() == "disabled"]

            output_lines.append(
                f"[*] Found {len(all_privileges)} privileges "
                f"({len(enabled_privs)} enabled, {len(disabled_privs)} disabled)"
            )
            output_lines.append("")

            # --- List all privileges ---
            output_lines.append("[*] All Token Privileges:")
            output_lines.append("-" * 60)
            output_lines.append(
                f"    {'Privilege Name':<40} {'State':<12}"
            )
            output_lines.append(
                f"    {'-' * 39:<40} {'-' * 11:<12}"
            )
            for priv in all_privileges:
                state_marker = "[+]" if priv["state"].lower() == "enabled" else "[-]"
                output_lines.append(
                    f"    {priv['name']:<40} {state_marker} {priv['state']}"
                )
            output_lines.append("")

            # --- Identify exploitable privileges ---
            include_disabled = self.get_option("INCLUDE_DISABLED")
            exploitable = self._identify_exploitable(
                all_privileges, include_disabled=include_disabled
            )
            structured["exploitable_privileges"] = exploitable

            if exploitable:
                output_lines.append(
                    f"[!] EXPLOITABLE PRIVILEGES FOUND: {len(exploitable)}"
                )
                output_lines.append("=" * 60)
                output_lines.append("")

                for item in exploitable:
                    state = item["state"]
                    risk = item["risk"].upper()
                    output_lines.append(
                        f"  [{risk}] {item['privilege']} ({state})"
                    )
                    output_lines.append(f"  {'-' * 56}")
                    output_lines.append(f"    Description: {item['description']}")
                    output_lines.append("    Techniques:")
                    for tech in item["techniques"]:
                        output_lines.append(f"      - {tech}")
                    output_lines.append("    Recommended modules:")
                    for mod in item["modules"]:
                        output_lines.append(f"      -> use {mod}")
                    output_lines.append("")
            else:
                output_lines.append(
                    "[*] No exploitable privileges detected in current token"
                )
                output_lines.append("")

            # --- Summary ---
            structured["summary"] = {
                "total_privileges": len(all_privileges),
                "enabled_count": len(enabled_privs),
                "disabled_count": len(disabled_privs),
                "exploitable_count": len(exploitable),
                "exploitable_enabled_count": sum(
                    1 for e in exploitable if e["state"].lower() == "enabled"
                ),
            }

            output_lines.append("=" * 70)
            summary = structured["summary"]
            output_lines.append(
                f"  SUMMARY: {summary['exploitable_count']} exploitable privilege(s), "
                f"{summary['exploitable_enabled_count']} currently enabled"
            )
            output_lines.append("=" * 70)

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Privilege enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)

        # Recommend modules based on findings
        next_modules: list[str] = []
        for item in exploitable:
            if item["state"].lower() == "enabled":
                next_modules.extend(item["modules"])
        # Deduplicate while preserving order
        seen: set[str] = set()
        unique_next: list[str] = []
        for m in next_modules:
            if m not in seen:
                seen.add(m)
                unique_next.append(m)

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1033"],
            next_recommended=unique_next,
            start_time=start_time,
            end_time=end_time,
        )

    async def cleanup(self, session: Any) -> bool:
        """No cleanup needed — read-only enumeration."""
        return True

    # ======================================================================
    # Parsing and analysis helpers
    # ======================================================================

    async def _exec(self, session: Any, command: str) -> tuple[str, str, int]:
        """Execute a command and return (stdout, stderr, return_code)."""
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        return (str(result) if result else "", "", 0)

    @staticmethod
    def _parse_privileges(output: str) -> list[dict[str, str]]:
        """Parse ``whoami /priv`` output into a structured list.

        Each entry contains: name, description, state.

        Uses :func:`winxploit.utils.locale.parse_whoami_priv` for
        locale-aware parsing that handles English, German, French,
        Spanish, Japanese, and other Windows locales.
        """
        parsed = parse_whoami_priv(output)
        privileges: list[dict[str, str]] = []
        for priv in parsed:
            privileges.append(
                {
                    "name": priv.name,
                    "description": priv.description,
                    "state": "Enabled" if priv.enabled else "Disabled",
                }
            )
        return privileges

    @staticmethod
    def _identify_exploitable(
        privileges: list[dict[str, str]],
        *,
        include_disabled: bool = True,
    ) -> list[dict[str, Any]]:
        """Cross-reference parsed privileges against the known-exploitable
        mapping and return detailed findings.

        Args:
            privileges: Parsed privilege list from ``_parse_privileges``.
            include_disabled: If ``True``, also report disabled exploitable
                privileges (they may still be enabled via token manipulation).

        Returns:
            List of dicts with keys: privilege, state, risk, description,
            techniques, modules, mitre.
        """
        exploitable: list[dict[str, Any]] = []

        for priv in privileges:
            priv_name = priv["name"]
            state = priv["state"]

            if priv_name not in EXPLOITABLE_PRIVILEGES:
                continue

            if not include_disabled and state.lower() == "disabled":
                continue

            mapping = EXPLOITABLE_PRIVILEGES[priv_name]
            exploitable.append(
                {
                    "privilege": priv_name,
                    "state": state,
                    "risk": mapping["risk"],
                    "description": mapping["description"],
                    "techniques": mapping["techniques"],
                    "modules": mapping["modules"],
                    "mitre": mapping["mitre"],
                }
            )

        # Sort: enabled first, then by risk (critical > high)
        risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        exploitable.sort(
            key=lambda x: (
                0 if x["state"].lower() == "enabled" else 1,
                risk_order.get(x["risk"], 99),
            )
        )

        return exploitable
