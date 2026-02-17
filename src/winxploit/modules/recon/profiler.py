"""
winxploit.modules.recon.profiler - Master Target Profiler
==========================================================

Orchestrates comprehensive target enumeration to build a unified profile
of the Windows system.  Collects OS information, user context, domain
membership, PowerShell and .NET versions, environment variables, and
system configuration data.

This module is typically the **first** module executed against a new
session and its output feeds downstream modules (service enumeration,
privilege analysis, patch checking, etc.).

MITRE ATT&CK: T1082 (System Information Discovery)
               T1033 (System Owner/User Discovery)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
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
from winxploit.utils.locale import (
    is_system_user,
    parse_systeminfo,
    parse_whoami_priv,
    sanitize_command_arg,
)


class Profiler(BaseModule):
    """Master profiler that enumerates the target system and builds a
    unified, structured profile covering OS, user, domain, runtime
    environments, and configuration.

    The profiler intentionally runs only standard, low-noise commands
    (``systeminfo``, ``whoami``, ``wmic``, ``reg query``) that blend
    with normal administrative activity.
    """

    # -- Module metadata ----------------------------------------------------

    name = "recon/profiler"
    description = (
        "Master target profiler — enumerates OS, user context, domain, "
        "PowerShell/.NET versions, and environment variables"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1082/",
        "https://attack.mitre.org/techniques/T1033/",
    ]
    mitre_attack = ["T1082", "T1033"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation (systeminfo, whoami, wmic, reg)"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for the profiler."""
        self.register_option(
            name="TARGET",
            description="Target host (informational; execution uses the session)",
            option_type=OptionType.ADDRESS,
            required=False,
        )
        self.register_option(
            name="COLLECT_ENV",
            description="Also collect environment variables",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="COLLECT_DOTNET",
            description="Enumerate installed .NET Framework versions",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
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
        """Verify that the session can execute basic commands.

        The profiler is always applicable — it only needs a working shell.
        """
        try:
            result = await session.execute("whoami")
            if hasattr(result, "return_code"):
                if result.return_code == 0 and result.stdout.strip():
                    return CheckResult.likely_vulnerable(
                        confidence=1.0,
                        details=f"Session active as {result.stdout.strip()}",
                    )
                return CheckResult.not_vulnerable(
                    details=f"Command execution failed (rc={result.return_code})",
                )
            # SessionProtocol returns str
            if result and isinstance(result, str) and result.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details=f"Session active as {result.strip()}",
                )
            return CheckResult.not_vulnerable(
                details="Command execution returned empty output",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Session not functional: {exc}",
            )

    async def run(self, session: Any) -> ModuleResult:
        """Execute the full profiling workflow and return structured results."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  WINXPLOIT TARGET PROFILER")
        output_lines.append("=" * 70)
        output_lines.append("")

        try:
            # ---- OS Information ----
            os_info = await self._collect_os_info(session)
            structured["os_info"] = os_info
            output_lines.extend(self._format_os_info(os_info))

            # ---- User Information ----
            user_info = await self._collect_user_info(session)
            structured["user_info"] = user_info
            output_lines.extend(self._format_user_info(user_info))

            # ---- Domain Information ----
            domain_info = await self._collect_domain_info(session, os_info)
            structured["domain_info"] = domain_info
            output_lines.extend(self._format_domain_info(domain_info))

            # ---- PowerShell Version ----
            ps_version = await self._collect_ps_version(session)
            structured["ps_version"] = ps_version
            output_lines.extend(self._format_ps_version(ps_version))

            # ---- .NET Versions ----
            if self.get_option("COLLECT_DOTNET"):
                dotnet_versions = await self._collect_dotnet_versions(session)
                structured["dotnet_versions"] = dotnet_versions
                output_lines.extend(self._format_dotnet_versions(dotnet_versions))

            # ---- Environment Variables ----
            if self.get_option("COLLECT_ENV"):
                environment = await self._collect_environment(session)
                structured["environment"] = environment
                output_lines.extend(self._format_environment(environment))

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Profiler execution failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("")
        output_lines.append("=" * 70)
        output_lines.append("  PROFILING COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1082", "T1033"],
            next_recommended=[
                "recon/services",
                "recon/privileges",
                "recon/patches",
                "recon/software",
            ],
            start_time=start_time,
            end_time=end_time,
        )

    async def cleanup(self, session: Any) -> bool:
        """No cleanup needed — profiler is read-only."""
        return True

    # ======================================================================
    # Data collection helpers
    # ======================================================================

    async def _exec(self, session: Any, command: str) -> tuple[str, str, int]:
        """Execute a command and return (stdout, stderr, return_code).

        Handles both ``CommandResult`` objects and raw string returns from
        the session protocol.
        """
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        # Fallback for simple protocol returning str
        return (str(result) if result else "", "", 0)

    # -- OS Info -----------------------------------------------------------

    async def _collect_os_info(self, session: Any) -> dict[str, Any]:
        """Gather operating system details from systeminfo and wmic."""
        info: dict[str, Any] = {
            "name": "Unknown",
            "version": "Unknown",
            "build": "Unknown",
            "arch": "Unknown",
            "install_date": "Unknown",
            "last_boot": "Unknown",
            "uptime": "Unknown",
            "hostname": "Unknown",
        }

        # --- systeminfo ---
        stdout, _, _ = await self._exec(session, "systeminfo")
        if stdout:
            info.update(self._parse_systeminfo(stdout))

        # --- wmic os ---
        stdout, _, _ = await self._exec(
            session,
            "wmic os get Caption,Version,BuildNumber,OSArchitecture,"
            "InstallDate,LastBootUpTime,CSName /format:list",
        )
        if stdout:
            info.update(self._parse_wmic_os(stdout))

        # --- hostname as fallback ---
        if info["hostname"] == "Unknown":
            stdout, _, _ = await self._exec(session, "hostname")
            if stdout and stdout.strip():
                info["hostname"] = stdout.strip()

        return info

    @staticmethod
    def _parse_systeminfo(output: str) -> dict[str, Any]:
        """Extract key/value pairs from raw ``systeminfo`` output.

        Uses :func:`winxploit.utils.locale.parse_systeminfo` for
        locale-aware field matching, then supplements with raw parsing
        for fields not covered by the helper.
        """
        data: dict[str, Any] = {}

        # Use locale-aware parser for core fields
        si = parse_systeminfo(output)
        if si.hostname:
            data["hostname"] = si.hostname
        if si.os_name:
            data["name"] = si.os_name
        if si.os_version:
            data["version"] = si.os_version
        if si.os_build:
            data["build"] = si.os_build
        if si.architecture:
            data["arch"] = si.architecture

        # Supplement with raw parsing for fields not in the locale helper
        for line in output.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if not value:
                continue

            if "original install date" in key or "installationsdatum" in key:
                data.setdefault("install_date", value)
            elif "system boot time" in key or "systemstartzeit" in key:
                data.setdefault("last_boot", value)
            elif "system manufacturer" in key or "systemhersteller" in key:
                data.setdefault("manufacturer", value)
            elif "system model" in key or "systemmodell" in key:
                data.setdefault("model", value)
            elif "total physical memory" in key:
                data.setdefault("total_memory", value)
        return data

    @staticmethod
    def _parse_wmic_os(output: str) -> dict[str, Any]:
        """Parse key=value output from ``wmic os get ... /format:list``."""
        data: dict[str, Any] = {}
        for line in output.splitlines():
            line = line.strip()
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if not value:
                continue

            if key == "Caption":
                data["name"] = value
            elif key == "Version":
                data["version"] = value
            elif key == "BuildNumber":
                data["build"] = value
            elif key == "OSArchitecture":
                data["arch"] = value
            elif key == "InstallDate":
                data["install_date"] = value
            elif key == "LastBootUpTime":
                data["last_boot"] = value
            elif key == "CSName":
                data["hostname"] = value
        return data

    # -- User Info ---------------------------------------------------------

    async def _collect_user_info(self, session: Any) -> dict[str, Any]:
        """Gather current user context, groups, and privileges."""
        info: dict[str, Any] = {
            "username": "Unknown",
            "groups": [],
            "privileges": [],
            "integrity_level": "Unknown",
            "is_admin": False,
            "is_system": False,
            "logon_server": "Unknown",
        }

        # --- whoami ---
        stdout, _, _ = await self._exec(session, "whoami")
        if stdout and stdout.strip():
            info["username"] = stdout.strip()
            info["is_system"] = is_system_user(stdout)

        # --- whoami /groups ---
        stdout, _, _ = await self._exec(session, "whoami /groups")
        if stdout:
            groups, integrity = self._parse_groups(stdout)
            info["groups"] = groups
            info["integrity_level"] = integrity

            # Check for admin group membership
            admin_sids = [
                "s-1-5-32-544",      # BUILTIN\Administrators
                "s-1-5-18",          # NT AUTHORITY\SYSTEM
                "s-1-5-19",          # NT AUTHORITY\LOCAL SERVICE
                "s-1-5-20",          # NT AUTHORITY\NETWORK SERVICE
            ]
            for group in groups:
                sid_lower = group.get("sid", "").lower()
                name_lower = group.get("name", "").lower()
                if sid_lower in admin_sids or "administrators" in name_lower:
                    info["is_admin"] = True
                    break

        # --- whoami /priv ---
        stdout, _, _ = await self._exec(session, "whoami /priv")
        if stdout:
            info["privileges"] = self._parse_privileges(stdout)

        # --- Logon server ---
        stdout, _, _ = await self._exec(session, "echo %LOGONSERVER%")
        if stdout and stdout.strip() and "%" not in stdout:
            info["logon_server"] = stdout.strip()

        return info

    @staticmethod
    def _parse_groups(output: str) -> tuple[list[dict[str, str]], str]:
        """Parse ``whoami /groups`` output into a list of group dicts and
        the integrity level string."""
        groups: list[dict[str, str]] = []
        integrity = "Unknown"
        in_table = False

        for line in output.splitlines():
            stripped = line.strip()

            # Detect integrity level from mandatory labels
            lower = stripped.lower()
            if "mandatory level" in lower:
                if "system mandatory level" in lower:
                    integrity = "System"
                elif "high mandatory level" in lower:
                    integrity = "High"
                elif "medium mandatory level" in lower:
                    integrity = "Medium"
                elif "low mandatory level" in lower:
                    integrity = "Low"
                elif "untrusted mandatory level" in lower:
                    integrity = "Untrusted"

            if not stripped or stripped.startswith("=") or stripped.startswith("-"):
                if stripped.startswith("="):
                    in_table = True
                continue

            if not in_table:
                continue

            # The table columns are: Group Name, Type, SID, Attributes
            # They are separated by variable whitespace.  We attempt a
            # heuristic split: SIDs start with S-1-.
            sid_match = re.search(r"(S-1-[\d-]+)", stripped)
            if sid_match:
                sid = sid_match.group(1)
                name_part = stripped[: sid_match.start()].strip()
                attr_part = stripped[sid_match.end() :].strip()

                # Try to split name_part into name and type
                # Type is usually the last word: "Well-known group", "Alias", etc.
                group_type = ""
                group_name = name_part
                for known_type in [
                    "Well-known group",
                    "Alias",
                    "Group",
                    "Label",
                    "User",
                ]:
                    if name_part.endswith(known_type):
                        group_name = name_part[: -len(known_type)].strip()
                        group_type = known_type
                        break

                groups.append(
                    {
                        "name": group_name,
                        "type": group_type,
                        "sid": sid,
                        "attributes": attr_part,
                    }
                )

        return groups, integrity

    @staticmethod
    def _parse_privileges(output: str) -> list[dict[str, str]]:
        """Parse ``whoami /priv`` output into a list of privilege dicts."""
        privileges: list[dict[str, str]] = []
        in_table = False

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("="):
                in_table = True
                continue
            if not in_table:
                continue

            # Columns: Privilege Name, Description, State
            # We rely on the fact that privilege names start with "Se"
            if stripped.startswith("Se"):
                parts = stripped.split()
                if len(parts) >= 2:
                    priv_name = parts[0]
                    state = parts[-1]  # Last word is Enabled/Disabled
                    description = " ".join(parts[1:-1])
                    privileges.append(
                        {
                            "name": priv_name,
                            "description": description,
                            "state": state,
                        }
                    )

        return privileges

    # -- Domain Info -------------------------------------------------------

    async def _collect_domain_info(
        self, session: Any, os_info: dict[str, Any]
    ) -> dict[str, Any]:
        """Determine domain membership and domain details."""
        info: dict[str, Any] = {
            "domain": "WORKGROUP",
            "is_domain_joined": False,
            "domain_controller": "Unknown",
            "dns_domain": "Unknown",
            "site": "Unknown",
        }

        # --- wmic computersystem ---
        stdout, _, _ = await self._exec(
            session,
            "wmic computersystem get Domain,DomainRole,PartOfDomain /format:list",
        )
        if stdout:
            for line in stdout.splitlines():
                line = line.strip()
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if key == "Domain":
                    info["domain"] = value
                elif key == "PartOfDomain":
                    info["is_domain_joined"] = value.lower() == "true"
                elif key == "DomainRole":
                    role_map = {
                        "0": "Standalone Workstation",
                        "1": "Member Workstation",
                        "2": "Standalone Server",
                        "3": "Member Server",
                        "4": "Backup Domain Controller",
                        "5": "Primary Domain Controller",
                    }
                    info["domain_role"] = role_map.get(value, value)

        # --- nltest /dsgetdc (only if domain-joined) ---
        if info["is_domain_joined"]:
            safe_domain = sanitize_command_arg(info["domain"])
            stdout, _, rc = await self._exec(
                session, f'nltest /dsgetdc:{safe_domain}'
            )
            if stdout and rc == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line.startswith("DC:"):
                        info["domain_controller"] = line.split(":", 1)[1].strip().strip("\\")
                    elif line.startswith("Dom Name:"):
                        info["dns_domain"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Our Site Name:"):
                        info["site"] = line.split(":", 1)[1].strip()

        return info

    # -- PowerShell Version ------------------------------------------------

    async def _collect_ps_version(self, session: Any) -> dict[str, Any]:
        """Retrieve the installed PowerShell version."""
        info: dict[str, Any] = {
            "major": 0,
            "minor": 0,
            "full_version": "Unknown",
            "edition": "Unknown",
            "clm_enabled": False,
        }

        # Use reg query for PS version (avoids launching PowerShell)
        stdout, _, _ = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine" '
            "/v PowerShellVersion",
        )
        if stdout:
            match = re.search(r"PowerShellVersion\s+REG_SZ\s+([\d.]+)", stdout)
            if match:
                info["full_version"] = match.group(1)
                parts = match.group(1).split(".")
                if len(parts) >= 1:
                    with contextlib.suppress(ValueError):
                        info["major"] = int(parts[0])
                if len(parts) >= 2:
                    with contextlib.suppress(ValueError):
                        info["minor"] = int(parts[1])

        # Fallback: try PSv2 key if v3+ not found
        if info["full_version"] == "Unknown":
            stdout, _, _ = await self._exec(
                session,
                'reg query "HKLM\\SOFTWARE\\Microsoft\\PowerShell\\1\\PowerShellEngine" '
                "/v PowerShellVersion",
            )
            if stdout:
                match = re.search(r"PowerShellVersion\s+REG_SZ\s+([\d.]+)", stdout)
                if match:
                    info["full_version"] = match.group(1)
                    parts = match.group(1).split(".")
                    if len(parts) >= 1:
                        with contextlib.suppress(ValueError):
                            info["major"] = int(parts[0])
                    if len(parts) >= 2:
                        with contextlib.suppress(ValueError):
                            info["minor"] = int(parts[1])

        # Check CLM (Constrained Language Mode) via direct PowerShell query
        # This is more reliable than checking ExecutionPolicy, which does
        # not actually indicate CLM status.
        stdout, _, rc = await self._exec(
            session,
            'powershell.exe -NoProfile -NonInteractive -Command '
            '"$ExecutionContext.SessionState.LanguageMode"',
        )
        if rc == 0 and stdout.strip():
            mode = stdout.strip().lower()
            if "constrainedlanguage" in mode:
                info["clm_enabled"] = True
                info["language_mode"] = "ConstrainedLanguage"
            elif "fulllanguage" in mode:
                info["language_mode"] = "FullLanguage"
            else:
                info["language_mode"] = stdout.strip()

        return info

    # -- .NET Versions -----------------------------------------------------

    async def _collect_dotnet_versions(self, session: Any) -> list[dict[str, str]]:
        """Enumerate installed .NET Framework versions from the registry."""
        versions: list[dict[str, str]] = []

        # .NET 4.5+
        stdout, _, _ = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full" '
            "/v Release",
        )
        if stdout:
            match = re.search(r"Release\s+REG_DWORD\s+0x([0-9a-fA-F]+)", stdout)
            if match:
                release_num = int(match.group(1), 16)
                version_str = self._dotnet_release_to_version(release_num)
                versions.append(
                    {
                        "version": version_str,
                        "release": str(release_num),
                        "key": "v4\\Full",
                    }
                )

        # .NET 3.5
        stdout, _, _ = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.5" '
            "/v Version",
        )
        if stdout:
            match = re.search(r"Version\s+REG_SZ\s+([\d.]+)", stdout)
            if match:
                versions.append(
                    {
                        "version": match.group(1),
                        "release": "",
                        "key": "v3.5",
                    }
                )

        # .NET 3.0
        stdout, _, _ = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.0" '
            "/v Version",
        )
        if stdout:
            match = re.search(r"Version\s+REG_SZ\s+([\d.]+)", stdout)
            if match:
                versions.append(
                    {
                        "version": match.group(1),
                        "release": "",
                        "key": "v3.0",
                    }
                )

        # .NET 2.0
        stdout, _, _ = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v2.0.50727" '
            "/v Version",
        )
        if stdout:
            match = re.search(r"Version\s+REG_SZ\s+([\d.]+)", stdout)
            if match:
                versions.append(
                    {
                        "version": match.group(1),
                        "release": "",
                        "key": "v2.0.50727",
                    }
                )

        # .NET Core / .NET 5+ — use ``dotnet --list-runtimes`` first,
        # fall back to registry keys for .NET 5+ SDK/Runtime.
        stdout, _, rc = await self._exec(session, "dotnet --list-runtimes 2>nul")
        if rc == 0 and stdout and stdout.strip():
            for rt_line in stdout.strip().splitlines():
                rt_line = rt_line.strip()
                # Lines look like: Microsoft.NETCore.App 6.0.25 [C:\Program Files\dotnet\shared\...]
                rt_match = re.match(
                    r"^([\w.]+)\s+([\d.]+(?:-[\w.]+)?)\s+\[",
                    rt_line,
                )
                if rt_match:
                    versions.append(
                        {
                            "version": rt_match.group(2),
                            "release": "",
                            "key": rt_match.group(1),
                        }
                    )
        else:
            # Fallback: check registry for .NET 5+ installations
            for net_ver in ("5.0", "6.0", "7.0", "8.0", "9.0"):
                stdout, _, rc = await self._exec(
                    session,
                    f'reg query "HKLM\\SOFTWARE\\dotnet\\Setup\\InstalledVersions\\x64\\sharedfx\\'
                    f'Microsoft.NETCore.App" /v {net_ver}* 2>nul',
                )
                if rc == 0 and stdout and "REG_" in stdout:
                    versions.append(
                        {
                            "version": net_ver,
                            "release": "",
                            "key": "Microsoft.NETCore.App",
                        }
                    )

        return versions

    @staticmethod
    def _dotnet_release_to_version(release: int) -> str:
        """Map a .NET Framework release number to its marketing version."""
        if release >= 533320:
            return "4.8.1"
        if release >= 528040:
            return "4.8"
        if release >= 461808:
            return "4.7.2"
        if release >= 461308:
            return "4.7.1"
        if release >= 460798:
            return "4.7"
        if release >= 394802:
            return "4.6.2"
        if release >= 394254:
            return "4.6.1"
        if release >= 393295:
            return "4.6"
        if release >= 379893:
            return "4.5.2"
        if release >= 378675:
            return "4.5.1"
        if release >= 378389:
            return "4.5"
        return f"4.x (release={release})"

    # -- Environment Variables ---------------------------------------------

    async def _collect_environment(self, session: Any) -> dict[str, str]:
        """Collect environment variables via the ``set`` command."""
        env: dict[str, str] = {}
        stdout, _, _ = await self._exec(session, "set")
        if not stdout:
            return env

        for line in stdout.splitlines():
            line = line.strip()
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            if key:
                env[key] = value

        return env

    # ======================================================================
    # Output formatting helpers
    # ======================================================================

    @staticmethod
    def _format_os_info(info: dict[str, Any]) -> list[str]:
        lines = [
            "[*] OS Information",
            "-" * 40,
            f"    Hostname    : {info.get('hostname', 'Unknown')}",
            f"    OS Name     : {info.get('name', 'Unknown')}",
            f"    OS Version  : {info.get('version', 'Unknown')}",
            f"    Build       : {info.get('build', 'Unknown')}",
            f"    Architecture: {info.get('arch', 'Unknown')}",
            f"    Install Date: {info.get('install_date', 'Unknown')}",
            f"    Last Boot   : {info.get('last_boot', 'Unknown')}",
        ]
        if "manufacturer" in info:
            lines.append(f"    Manufacturer: {info['manufacturer']}")
        if "model" in info:
            lines.append(f"    Model       : {info['model']}")
        if "total_memory" in info:
            lines.append(f"    Total Memory: {info['total_memory']}")
        lines.append("")
        return lines

    @staticmethod
    def _format_user_info(info: dict[str, Any]) -> list[str]:
        lines = [
            "[*] User Information",
            "-" * 40,
            f"    Username       : {info.get('username', 'Unknown')}",
            f"    Integrity Level: {info.get('integrity_level', 'Unknown')}",
            f"    Is Admin       : {'Yes' if info.get('is_admin') else 'No'}",
            f"    Is SYSTEM      : {'Yes' if info.get('is_system') else 'No'}",
            f"    Logon Server   : {info.get('logon_server', 'Unknown')}",
        ]

        groups = info.get("groups", [])
        if groups:
            lines.append(f"    Groups ({len(groups)}):")
            for grp in groups[:15]:  # Limit display to 15 groups
                lines.append(f"      - {grp.get('name', '?')} ({grp.get('sid', '?')})")
            if len(groups) > 15:
                lines.append(f"      ... and {len(groups) - 15} more")

        privileges = info.get("privileges", [])
        if privileges:
            enabled_count = sum(
                1 for p in privileges if p.get("state", "").lower() == "enabled"
            )
            lines.append(
                f"    Privileges: {len(privileges)} total, {enabled_count} enabled"
            )

        lines.append("")
        return lines

    @staticmethod
    def _format_domain_info(info: dict[str, Any]) -> list[str]:
        joined = "Yes" if info.get("is_domain_joined") else "No"
        lines = [
            "[*] Domain Information",
            "-" * 40,
            f"    Domain          : {info.get('domain', 'Unknown')}",
            f"    Domain Joined   : {joined}",
        ]
        if info.get("is_domain_joined"):
            lines.extend(
                [
                    f"    Domain Role     : {info.get('domain_role', 'Unknown')}",
                    f"    Domain Controller: {info.get('domain_controller', 'Unknown')}",
                    f"    DNS Domain      : {info.get('dns_domain', 'Unknown')}",
                    f"    Site            : {info.get('site', 'Unknown')}",
                ]
            )
        lines.append("")
        return lines

    @staticmethod
    def _format_ps_version(info: dict[str, Any]) -> list[str]:
        lines = [
            "[*] PowerShell Information",
            "-" * 40,
            f"    Version         : {info.get('full_version', 'Unknown')}",
            f"    Language Mode   : {info.get('language_mode', 'Unknown')}",
            f"    CLM Enabled     : {'Yes' if info.get('clm_enabled') else 'No'}",
            "",
        ]
        return lines

    @staticmethod
    def _format_dotnet_versions(versions: list[dict[str, str]]) -> list[str]:
        lines = [
            "[*] .NET Framework Versions",
            "-" * 40,
        ]
        if versions:
            for v in versions:
                release_info = f" (release {v['release']})" if v.get("release") else ""
                lines.append(f"    {v['key']}: {v['version']}{release_info}")
        else:
            lines.append("    No .NET Framework versions detected")
        lines.append("")
        return lines

    @staticmethod
    def _format_environment(env: dict[str, str]) -> list[str]:
        """Format environment variables, highlighting security-relevant ones."""
        interesting_keys = {
            "PATH",
            "PATHEXT",
            "COMPUTERNAME",
            "USERDOMAIN",
            "USERNAME",
            "USERPROFILE",
            "PROCESSOR_ARCHITECTURE",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "WINDIR",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "COMMONPROGRAMFILES",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
        }
        lines = [
            f"[*] Environment Variables ({len(env)} total)",
            "-" * 40,
        ]
        # Show interesting ones first
        shown = set()
        for key in sorted(interesting_keys):
            for env_key, env_val in env.items():
                if env_key.upper() == key:
                    lines.append(f"    {env_key}={env_val}")
                    shown.add(env_key)
                    break
        remaining = len(env) - len(shown)
        if remaining > 0:
            lines.append(f"    ... and {remaining} additional variables")
        lines.append("")
        return lines
