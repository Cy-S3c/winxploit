"""
winxploit.modules.recon.services - Service Enumeration & Vulnerability Analysis
================================================================================

Enumerates Windows services and performs automated vulnerability analysis
including:

- **Unquoted service paths**: Paths with spaces that are not quoted,
  allowing DLL/binary planting.
- **Weak binary permissions**: Service executables writable by the current
  user, enabling binary replacement.
- **Weak service DACLs**: Services whose security descriptor allows the
  current user to reconfigure the service (change binPath, start, stop).

MITRE ATT&CK: T1007 (System Service Discovery)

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
from winxploit.utils.locale import parse_sc_query, sanitize_command_arg


class Services(BaseModule):
    """Enumerate Windows services and identify privilege-escalation
    opportunities through unquoted paths, weak file permissions, and
    modifiable service DACLs.
    """

    # -- Module metadata ----------------------------------------------------

    name = "recon/services"
    description = (
        "Enumerate Windows services and detect unquoted paths, "
        "weak binary permissions, and modifiable service DACLs"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1007/",
        "https://attack.mitre.org/techniques/T1574/009/",  # Unquoted path
        "https://attack.mitre.org/techniques/T1574/010/",  # Service file perms
    ]
    mitre_attack = ["T1007"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation (wmic, sc, icacls)"]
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
            name="CHECK_PERMS",
            description="Check binary file permissions with icacls",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="CHECK_DACL",
            description="Check service DACLs with sc sdshow",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="MAX_DACL_CHECKS",
            description="Maximum number of services to check DACLs for (0=all)",
            option_type=OptionType.INTEGER,
            required=False,
            default=50,
        )
        self.register_option(
            name="TIMEOUT",
            description="Per-command timeout in seconds",
            option_type=OptionType.INTEGER,
            required=False,
            default=30,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify the session can enumerate services."""
        try:
            stdout, _, rc = await self._exec(session, "sc query state= all | findstr SERVICE_NAME")
            if rc == 0 and stdout.strip():
                count = len(stdout.strip().splitlines())
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details=f"Service enumeration available ({count} services detected)",
                )
            return CheckResult.not_vulnerable(
                details="Cannot enumerate services",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(details=f"Check failed: {exc}")

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate services and perform vulnerability analysis."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  WINXPLOIT SERVICE ENUMERATION")
        output_lines.append("=" * 70)
        output_lines.append("")

        try:
            # --- Get current user SID for permission checking ---
            current_user_sid = await self._get_current_user_sid(session)

            # --- Enumerate all services ---
            services = await self._enumerate_services(session)
            structured["services"] = services
            structured["total_services"] = len(services)

            output_lines.append(f"[*] Enumerated {len(services)} services")
            output_lines.append("")

            # --- Detect unquoted service paths ---
            unquoted = self._find_unquoted_paths(services)
            structured["unquoted_paths"] = unquoted
            output_lines.extend(self._format_unquoted_paths(unquoted))

            # --- Check binary permissions ---
            writable_binaries: list[dict[str, Any]] = []
            if self.get_option("CHECK_PERMS"):
                writable_binaries = await self._check_binary_permissions(
                    session, services
                )
                structured["writable_binaries"] = writable_binaries
                output_lines.extend(self._format_writable_binaries(writable_binaries))

            # --- Check service DACLs ---
            modifiable_services: list[dict[str, Any]] = []
            if self.get_option("CHECK_DACL"):
                modifiable_services = await self._check_service_dacls(
                    session, services, current_user_sid
                )
                structured["modifiable_services"] = modifiable_services
                output_lines.extend(
                    self._format_modifiable_services(modifiable_services)
                )

            # --- Summary ---
            vuln_count = len(unquoted) + len(writable_binaries) + len(modifiable_services)
            structured["vulnerability_count"] = vuln_count
            output_lines.append("")
            output_lines.append("=" * 70)
            output_lines.append(
                f"  SUMMARY: {vuln_count} potential service-based "
                f"privilege escalation vector(s) found"
            )
            output_lines.append("=" * 70)

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Service enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)

        next_modules = []
        if unquoted or writable_binaries or modifiable_services:
            next_modules.append("escalate/service/binary_replace")
            next_modules.append("escalate/service/unquoted_path")

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1007"],
            next_recommended=next_modules,
            start_time=start_time,
            end_time=end_time,
        )

    async def cleanup(self, session: Any) -> bool:
        """No cleanup needed — read-only enumeration."""
        return True

    # ======================================================================
    # Helpers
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

    async def _get_current_user_sid(self, session: Any) -> str:
        """Retrieve the SID of the current user."""
        stdout, _, _ = await self._exec(session, "whoami /user")
        if stdout:
            match = re.search(r"(S-1-[\d-]+)", stdout)
            if match:
                return match.group(1)
        return ""

    # -- Service enumeration -----------------------------------------------

    async def _enumerate_services(self, session: Any) -> list[dict[str, Any]]:
        """Enumerate all services using wmic csv output."""
        services: list[dict[str, Any]] = []

        stdout, _, rc = await self._exec(
            session,
            "wmic service get Name,DisplayName,State,StartMode,PathName,StartName "
            "/format:csv",
        )
        if rc != 0 or not stdout.strip():
            # Fallback to sc query + individual sc qc
            return await self._enumerate_services_fallback(session)

        lines = stdout.strip().splitlines()

        # Find header line
        header_line = None
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped and "Name" in stripped and "DisplayName" in stripped:
                header_line = i
                break

        if header_line is None:
            return await self._enumerate_services_fallback(session)

        headers = [h.strip() for h in lines[header_line].split(",")]

        for line in lines[header_line + 1 :]:
            line = line.strip()
            if not line:
                continue

            fields = line.split(",")
            # CSV from wmic prepends Node column
            if len(fields) < len(headers):
                continue

            # Align fields: wmic csv may have Node as first column
            if len(fields) > len(headers):
                fields = fields[len(fields) - len(headers) :]

            svc: dict[str, Any] = {}
            for header, value in zip(headers, fields):
                header_clean = header.strip()
                value_clean = value.strip()
                if header_clean == "Name":
                    svc["name"] = value_clean
                elif header_clean == "DisplayName":
                    svc["display_name"] = value_clean
                elif header_clean == "State":
                    svc["state"] = value_clean
                elif header_clean == "StartMode":
                    svc["start_mode"] = value_clean
                elif header_clean == "PathName":
                    svc["binary_path"] = value_clean
                elif header_clean == "StartName":
                    svc["service_account"] = value_clean

            if svc.get("name"):
                services.append(svc)

        return services

    async def _enumerate_services_fallback(
        self, session: Any
    ) -> list[dict[str, Any]]:
        """Fallback service enumeration using ``sc query`` and ``sc qc``.

        Uses :func:`winxploit.utils.locale.parse_sc_query` for locale-aware
        parsing of ``sc query`` output.
        """
        services: list[dict[str, Any]] = []

        stdout, _, rc = await self._exec(
            session, "sc query type= service state= all"
        )
        if rc != 0 or not stdout:
            return services

        # Use locale-aware parser to extract service names and states
        parsed_services = parse_sc_query(stdout)
        service_names = [svc.name for svc in parsed_services if svc.name]

        # Build a state lookup from the parsed data
        state_lookup = {svc.name: svc.state for svc in parsed_services}

        # Query each service for details
        for svc_name in service_names:
            svc: dict[str, Any] = {"name": svc_name}
            safe_name = sanitize_command_arg(svc_name)

            stdout, _, rc = await self._exec(session, f'sc qc "{safe_name}"')
            if rc == 0 and stdout:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line.startswith("DISPLAY_NAME"):
                        svc["display_name"] = line.split(":", 1)[1].strip() if ":" in line else ""
                    elif line.startswith("START_TYPE"):
                        svc["start_mode"] = line.split(":", 1)[1].strip() if ":" in line else ""
                    elif line.startswith("BINARY_PATH_NAME"):
                        svc["binary_path"] = line.split(":", 1)[1].strip() if ":" in line else ""
                    elif line.startswith("SERVICE_START_NAME"):
                        svc["service_account"] = line.split(":", 1)[1].strip() if ":" in line else ""

            # Use state from the locale-aware parsed data
            svc["state"] = state_lookup.get(svc_name, "unknown")

            services.append(svc)

        return services

    # -- Unquoted path detection -------------------------------------------

    @staticmethod
    def _find_unquoted_paths(services: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Identify services with unquoted binary paths containing spaces.

        A path is vulnerable if:
        1. It is NOT enclosed in quotes.
        2. It contains spaces.
        3. It does NOT reside in ``C:\\Windows\\system32`` (system binaries
           are generally not exploitable via this vector).
        """
        vulnerable: list[dict[str, Any]] = []

        for svc in services:
            binary_path = svc.get("binary_path", "")
            if not binary_path:
                continue

            # Skip if already quoted
            if binary_path.startswith('"'):
                continue

            # Extract the executable path (before any arguments)
            # Arguments typically start after .exe
            exe_match = re.match(r"^(.*?\.\w{2,3})\s", binary_path, re.IGNORECASE)
            exe_path = exe_match.group(1) if exe_match else binary_path

            # Must contain spaces
            if " " not in exe_path:
                continue

            # Skip system32 paths (generally not exploitable)
            if exe_path.lower().startswith("c:\\windows\\system32"):
                continue

            # Build the list of hijackable paths
            hijack_paths = []
            parts = exe_path.split("\\")
            for i in range(1, len(parts)):
                partial = "\\".join(parts[:i])
                # Each partial path with space creates a hijack opportunity
                if " " in parts[i - 1] if i > 0 else False:
                    hijack_paths.append(partial + ".exe")

            vulnerable.append(
                {
                    "service_name": svc.get("name", ""),
                    "display_name": svc.get("display_name", ""),
                    "binary_path": binary_path,
                    "start_mode": svc.get("start_mode", ""),
                    "service_account": svc.get("service_account", ""),
                    "hijack_paths": hijack_paths,
                }
            )

        return vulnerable

    # -- Binary permission check -------------------------------------------

    async def _check_binary_permissions(
        self, session: Any, services: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Use ``icacls`` to check if service binaries are writable."""
        writable: list[dict[str, Any]] = []
        checked_paths: set[str] = set()

        for svc in services:
            binary_path = svc.get("binary_path", "")
            if not binary_path:
                continue

            # Extract the actual executable path
            exe_path = self._extract_exe_path(binary_path)
            if not exe_path:
                continue

            # Skip already-checked paths
            normalized = exe_path.lower()
            if normalized in checked_paths:
                continue
            checked_paths.add(normalized)

            # Instead of blanket-rejecting System32 paths, we check
            # writability.  Some third-party services install into System32
            # subdirectories with weak ACLs.  Only skip core Windows
            # system binaries (svchost.exe, services.exe, etc.) that are
            # guaranteed protected by TrustedInstaller.
            safe_exe_path = sanitize_command_arg(exe_path)
            stdout, _, rc = await self._exec(session, f'icacls "{safe_exe_path}"')
            if rc != 0 or not stdout:
                continue

            # Check for write/modify/full-control permissions for
            # common user groups
            dangerous_perms = self._parse_icacls_for_weakness(stdout)
            if dangerous_perms:
                writable.append(
                    {
                        "service_name": svc.get("name", ""),
                        "display_name": svc.get("display_name", ""),
                        "binary_path": exe_path,
                        "start_mode": svc.get("start_mode", ""),
                        "service_account": svc.get("service_account", ""),
                        "permissions": dangerous_perms,
                    }
                )

        return writable

    @staticmethod
    def _extract_exe_path(binary_path: str) -> str:
        """Extract the executable filesystem path from a service binary
        path string, stripping quotes and arguments."""
        path = binary_path.strip()

        # Quoted path
        if path.startswith('"'):
            end_quote = path.find('"', 1)
            if end_quote > 0:
                return path[1:end_quote]
            return path.strip('"')

        # Unquoted: find the .exe boundary
        exe_match = re.match(r"^(.*?\.\w{2,3})(?:\s|$)", path, re.IGNORECASE)
        if exe_match:
            return exe_match.group(1)

        return path

    @staticmethod
    def _parse_icacls_for_weakness(icacls_output: str) -> list[dict[str, str]]:
        """Parse ``icacls`` output and identify dangerous permissions.

        Returns a list of dicts with ``principal`` and ``permissions`` keys
        for entries that grant modify, write, or full control to non-admin
        principals.
        """
        dangerous: list[dict[str, str]] = []
        # Principals that are expected to have write access
        safe_principals = {
            "nt authority\\system",
            "builtin\\administrators",
            "nt service\\trustedinstaller",
        }
        # Dangerous permission masks
        write_perms = {"(F)", "(M)", "(W)", "(WDAC)", "(WD)", "(WO)"}

        for line in icacls_output.splitlines():
            line = line.strip()
            if not line or "Successfully" in line:
                continue

            # Lines look like:  BUILTIN\Users:(I)(RX)
            # or                DESKTOP-ABC\user:(OI)(CI)(M)
            match = re.match(r"^\s*([^:]+):(.*)", line)
            if not match:
                continue

            principal = match.group(1).strip()
            perm_str = match.group(2).strip()

            if principal.lower() in safe_principals:
                continue

            # Check for dangerous permissions
            has_dangerous = False
            for perm in write_perms:
                if perm in perm_str:
                    has_dangerous = True
                    break

            if has_dangerous:
                dangerous.append(
                    {
                        "principal": principal,
                        "permissions": perm_str,
                    }
                )

        return dangerous

    # -- Service DACL check ------------------------------------------------

    async def _check_service_dacls(
        self,
        session: Any,
        services: list[dict[str, Any]],
        current_user_sid: str,
    ) -> list[dict[str, Any]]:
        """Check service security descriptors via ``sc sdshow`` to find
        services the current user can modify."""
        modifiable: list[dict[str, Any]] = []
        max_checks = self.get_option("MAX_DACL_CHECKS") or 0
        check_count = 0

        for svc in services:
            svc_name = svc.get("name", "")
            if not svc_name:
                continue

            if 0 < max_checks <= check_count:
                break
            check_count += 1

            safe_svc_name = sanitize_command_arg(svc_name)
            stdout, _, rc = await self._exec(session, f'sc sdshow "{safe_svc_name}"')
            if rc != 0 or not stdout:
                continue

            sddl = stdout.strip()
            permissions = self._parse_sddl_for_access(sddl, current_user_sid)
            if permissions:
                modifiable.append(
                    {
                        "service_name": svc_name,
                        "display_name": svc.get("display_name", ""),
                        "state": svc.get("state", ""),
                        "start_mode": svc.get("start_mode", ""),
                        "service_account": svc.get("service_account", ""),
                        "sddl": sddl,
                        "granted_access": permissions,
                    }
                )

        return modifiable

    @staticmethod
    def _parse_sddl_for_access(
        sddl: str, current_user_sid: str
    ) -> list[str]:
        """Parse an SDDL string and return a list of dangerous permissions
        granted to low-privilege principals.

        Looks for ACEs that grant:
        - DC (SERVICE_CHANGE_CONFIG) — ability to change binPath
        - WD (WRITE_DAC) — ability to rewrite the security descriptor
        - WO (WRITE_OWNER) — ability to take ownership
        - GA (GENERIC_ALL) — full control
        - RP/WP/CC/RC combined

        to non-administrative SIDs.
        """
        if not sddl:
            return []

        # Extract the DACL portion
        dacl_match = re.search(r"D:[^\(]*((?:\([^)]+\))+)", sddl)
        if not dacl_match:
            return []

        dacl_str = dacl_match.group(1)
        findings: list[str] = []

        # Well-known low-privilege SIDs to flag
        interesting_sids = {
            "BU": "BUILTIN\\Users",
            "WD": "Everyone",
            "AU": "Authenticated Users",
            "IU": "Interactive Users",
            "SU": "Service Users",
            "AN": "Anonymous",
        }

        # Parse individual ACEs: (ace_type;ace_flags;rights;;;sid)
        ace_pattern = re.compile(r"\(([^)]+)\)")
        for ace_match in ace_pattern.finditer(dacl_str):
            ace_parts = ace_match.group(1).split(";")
            if len(ace_parts) < 6:
                continue

            ace_type = ace_parts[0].strip()
            rights = ace_parts[2].strip()
            sid = ace_parts[5].strip()

            # Only check Allow ACEs
            if ace_type != "A":
                continue

            # Check if the SID is an interesting (low-priv) principal
            principal_name = ""
            if sid in interesting_sids:
                principal_name = interesting_sids[sid]
            elif current_user_sid and sid == current_user_sid:
                principal_name = f"Current User ({current_user_sid})"
            else:
                continue  # Not an interesting SID

            # Dangerous service rights — distinguish between
            # config-change (escalation) and start/stop (limited)
            dangerous_rights: list[str] = []
            if "GA" in rights:
                dangerous_rights.append("GENERIC_ALL [config+control]")
            if "DC" in rights:
                dangerous_rights.append("SERVICE_CHANGE_CONFIG [config]")
            if "WD" in rights:
                dangerous_rights.append("WRITE_DAC [config]")
            if "WO" in rights:
                dangerous_rights.append("WRITE_OWNER [config]")
            # Start/stop only — lower risk, but still useful
            if "RP" in rights and "WP" in rights:
                dangerous_rights.append("SERVICE_START+STOP [control]")
            elif "RP" in rights:
                dangerous_rights.append("SERVICE_START [control]")
            elif "WP" in rights:
                dangerous_rights.append("SERVICE_STOP [control]")

            if dangerous_rights:
                findings.append(
                    f"{principal_name}: {', '.join(dangerous_rights)}"
                )

        return findings

    # ======================================================================
    # Output formatting
    # ======================================================================

    @staticmethod
    def _format_unquoted_paths(items: list[dict[str, Any]]) -> list[str]:
        lines: list[str] = []
        if not items:
            lines.append("[*] No unquoted service paths found")
            lines.append("")
            return lines

        lines.append(f"[!] Unquoted Service Paths Found: {len(items)}")
        lines.append("-" * 50)
        for item in items:
            lines.append(f"    Service : {item['service_name']}")
            lines.append(f"    Display : {item.get('display_name', '')}")
            lines.append(f"    Path    : {item['binary_path']}")
            lines.append(f"    Start   : {item.get('start_mode', '')}")
            lines.append(f"    Account : {item.get('service_account', '')}")
            if item.get("hijack_paths"):
                lines.append("    Hijack candidates:")
                for hp in item["hijack_paths"]:
                    lines.append(f"      -> {hp}")
            lines.append("")
        return lines

    @staticmethod
    def _format_writable_binaries(items: list[dict[str, Any]]) -> list[str]:
        lines: list[str] = []
        if not items:
            lines.append("[*] No writable service binaries found")
            lines.append("")
            return lines

        lines.append(f"[!] Writable Service Binaries Found: {len(items)}")
        lines.append("-" * 50)
        for item in items:
            lines.append(f"    Service : {item['service_name']}")
            lines.append(f"    Binary  : {item['binary_path']}")
            lines.append(f"    Account : {item.get('service_account', '')}")
            for perm in item.get("permissions", []):
                lines.append(
                    f"    -> {perm['principal']}: {perm['permissions']}"
                )
            lines.append("")
        return lines

    @staticmethod
    def _format_modifiable_services(items: list[dict[str, Any]]) -> list[str]:
        lines: list[str] = []
        if not items:
            lines.append("[*] No modifiable service DACLs found")
            lines.append("")
            return lines

        lines.append(f"[!] Modifiable Service DACLs Found: {len(items)}")
        lines.append("-" * 50)
        for item in items:
            lines.append(f"    Service : {item['service_name']}")
            lines.append(f"    Display : {item.get('display_name', '')}")
            lines.append(f"    State   : {item.get('state', '')}")
            lines.append(f"    Account : {item.get('service_account', '')}")
            for access in item.get("granted_access", []):
                lines.append(f"    -> {access}")
            lines.append("")
        return lines
