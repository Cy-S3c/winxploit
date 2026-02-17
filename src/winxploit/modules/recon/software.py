"""
winxploit.modules.recon.software - Installed Software Enumeration
==================================================================

Enumerates installed software from the Windows registry (both 64-bit
and 32-bit Uninstall keys, plus per-user installs) and flags applications
that are of particular interest to an attacker:

- **Runtime environments**: Python, Java, PHP, Node.js, Ruby, Perl
- **Web servers / app servers**: Apache, Tomcat, Nginx, IIS (modules)
- **Database servers**: MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Redis
- **Remote access tools**: PuTTY, WinSCP, FileZilla, mRemoteNG, MobaXterm
- **Password managers**: KeePass, LastPass, 1Password
- **Security tools**: Wireshark, Nmap, Burp Suite, Process Hacker
- **Virtualization**: VMware, VirtualBox, Docker, Hyper-V tools
- **Development tools**: Git, Visual Studio, VS Code

These are flagged because they may contain stored credentials, be
misconfigured, or provide additional attack surface.

MITRE ATT&CK: T1518 (Software Discovery)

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
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Interesting software patterns (regex, lower-cased match)
# ---------------------------------------------------------------------------

INTERESTING_SOFTWARE: dict[str, dict[str, Any]] = {
    "python": {
        "pattern": r"python",
        "category": "runtime",
        "reason": "Scripting runtime; may allow execution outside applocker policies",
    },
    "java": {
        "pattern": r"java|jdk|jre",
        "category": "runtime",
        "reason": "Java runtime; potential deserialization / RCE vectors",
    },
    "php": {
        "pattern": r"\bphp\b",
        "category": "runtime",
        "reason": "PHP runtime; web shell / code execution potential",
    },
    "nodejs": {
        "pattern": r"node\.?js|node\b",
        "category": "runtime",
        "reason": "Node.js runtime; JavaScript execution outside browser",
    },
    "ruby": {
        "pattern": r"\bruby\b",
        "category": "runtime",
        "reason": "Ruby runtime; scripting and exploitation framework support",
    },
    "perl": {
        "pattern": r"\bperl\b",
        "category": "runtime",
        "reason": "Perl runtime; alternative scripting vector",
    },
    "apache": {
        "pattern": r"apache|httpd",
        "category": "web_server",
        "reason": "Web server; potential config files with credentials",
    },
    "tomcat": {
        "pattern": r"tomcat",
        "category": "web_server",
        "reason": "Java application server; tomcat-users.xml may contain credentials",
    },
    "nginx": {
        "pattern": r"nginx",
        "category": "web_server",
        "reason": "Web server/reverse proxy; config may contain upstream credentials",
    },
    "iis": {
        "pattern": r"internet information services|iis",
        "category": "web_server",
        "reason": "Microsoft web server; web.config and app pools of interest",
    },
    "mysql": {
        "pattern": r"mysql",
        "category": "database",
        "reason": "Database; may contain stored credentials, UDF escalation",
    },
    "postgresql": {
        "pattern": r"postgres",
        "category": "database",
        "reason": "Database; pg_hba.conf, extension-based code execution",
    },
    "mssql": {
        "pattern": r"sql server|mssql",
        "category": "database",
        "reason": "Microsoft SQL Server; xp_cmdshell, linked servers, credentials",
    },
    "oracle": {
        "pattern": r"oracle",
        "category": "database",
        "reason": "Oracle database; TNS listener, credential harvest",
    },
    "mongodb": {
        "pattern": r"mongo",
        "category": "database",
        "reason": "NoSQL database; potentially unauthenticated access",
    },
    "redis": {
        "pattern": r"redis",
        "category": "database",
        "reason": "In-memory store; often unauthenticated, RCE possible",
    },
    "putty": {
        "pattern": r"putty",
        "category": "remote_access",
        "reason": "SSH client; stored session credentials in registry",
    },
    "winscp": {
        "pattern": r"winscp",
        "category": "remote_access",
        "reason": "SCP/SFTP client; stored credentials (recoverable)",
    },
    "filezilla": {
        "pattern": r"filezilla",
        "category": "remote_access",
        "reason": "FTP client; stored credentials in XML config files",
    },
    "mremoteng": {
        "pattern": r"mremoteng|mremote",
        "category": "remote_access",
        "reason": "Remote desktop manager; encrypted credential storage (crackable)",
    },
    "mobaxterm": {
        "pattern": r"mobaxterm",
        "category": "remote_access",
        "reason": "Terminal/remote access; stored credentials in registry/ini",
    },
    "teamviewer": {
        "pattern": r"teamviewer",
        "category": "remote_access",
        "reason": "Remote access tool; stored credentials, lateral movement",
    },
    "anydesk": {
        "pattern": r"anydesk",
        "category": "remote_access",
        "reason": "Remote access tool; stored configuration and access tokens",
    },
    "keepass": {
        "pattern": r"keepass",
        "category": "password_manager",
        "reason": "Password manager; database file (.kdbx) contains all credentials",
    },
    "lastpass": {
        "pattern": r"lastpass",
        "category": "password_manager",
        "reason": "Password manager; browser extension with cached vault",
    },
    "1password": {
        "pattern": r"1password",
        "category": "password_manager",
        "reason": "Password manager; local vault data",
    },
    "wireshark": {
        "pattern": r"wireshark",
        "category": "security_tool",
        "reason": "Packet capture tool; indicates security practitioner",
    },
    "nmap": {
        "pattern": r"\bnmap\b",
        "category": "security_tool",
        "reason": "Network scanner; useful for post-exploitation",
    },
    "git": {
        "pattern": r"\bgit\b(?! gui)",
        "category": "development",
        "reason": "Version control; .git-credentials may contain tokens",
    },
    "visual studio": {
        "pattern": r"visual studio(?! code)",
        "category": "development",
        "reason": "IDE; compile-from-source capability, stored credentials",
    },
    "vscode": {
        "pattern": r"visual studio code|vs\s*code",
        "category": "development",
        "reason": "Editor; extensions may cache credentials/tokens",
    },
    "vmware": {
        "pattern": r"vmware",
        "category": "virtualization",
        "reason": "Virtualization; VM escape potential, guest isolation",
    },
    "virtualbox": {
        "pattern": r"virtualbox",
        "category": "virtualization",
        "reason": "Virtualization; shared folders, host network access",
    },
    "docker": {
        "pattern": r"docker",
        "category": "container",
        "reason": "Container runtime; Docker group membership = root equivalent",
    },
    "wsl": {
        "pattern": r"windows subsystem for linux|wsl",
        "category": "runtime",
        "reason": "WSL; Linux binary execution, potential bypass of Windows controls",
    },
}


class Software(BaseModule):
    """Enumerate installed software from the Windows registry and flag
    applications of interest to an attacker (credential stores, runtimes,
    servers, remote access tools).
    """

    # -- Module metadata ----------------------------------------------------

    name = "recon/software"
    description = (
        "Enumerate installed software from registry and flag "
        "security-relevant applications (credential stores, runtimes, "
        "servers, remote access tools)"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1518/",
    ]
    mitre_attack = ["T1518"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation (reg)"]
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
            name="INCLUDE_HKCU",
            description="Also enumerate per-user installations (HKCU)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="INCLUDE_WOW64",
            description="Enumerate 32-bit software on 64-bit systems (WOW6432Node)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify registry access for software enumeration."""
        try:
            stdout, _, rc = await self._exec(
                session,
                'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion'
                '\\Uninstall" /s /f DisplayName /d',
            )
            if rc == 0 and stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Registry software enumeration is available",
                )
            return CheckResult.not_vulnerable(
                details="Cannot query Uninstall registry keys",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(details=f"Check failed: {exc}")

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate installed software and identify interesting applications."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  WINXPLOIT SOFTWARE ENUMERATION")
        output_lines.append("=" * 70)
        output_lines.append("")

        try:
            all_software: list[dict[str, str]] = []

            # ---- HKLM 64-bit ----
            hklm_software = await self._enumerate_registry_key(
                session,
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                source="HKLM (64-bit)",
            )
            all_software.extend(hklm_software)

            # ---- HKLM 32-bit (WOW64) ----
            if self.get_option("INCLUDE_WOW64"):
                wow64_software = await self._enumerate_registry_key(
                    session,
                    "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows"
                    "\\CurrentVersion\\Uninstall",
                    source="HKLM (32-bit WOW64)",
                )
                all_software.extend(wow64_software)

            # ---- HKCU ----
            if self.get_option("INCLUDE_HKCU"):
                hkcu_software = await self._enumerate_registry_key(
                    session,
                    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                    source="HKCU (per-user)",
                )
                all_software.extend(hkcu_software)

            # Deduplicate by name+version
            all_software = self._deduplicate(all_software)
            structured["installed_software"] = all_software

            output_lines.append(
                f"[*] Total Installed Software: {len(all_software)}"
            )
            output_lines.append("-" * 60)

            # ---- Display software list ----
            if all_software:
                # Sort alphabetically
                sorted_sw = sorted(
                    all_software, key=lambda s: s.get("name", "").lower()
                )
                output_lines.append(
                    f"    {'Name':<40} {'Version':<18} {'Publisher'}"
                )
                output_lines.append(
                    f"    {'-' * 39:<40} {'-' * 17:<18} {'-' * 20}"
                )
                for sw in sorted_sw:
                    name = sw.get("name", "Unknown")
                    version = sw.get("version", "N/A")
                    publisher = sw.get("publisher", "N/A")
                    # Truncate long names
                    if len(name) > 38:
                        name = name[:35] + "..."
                    if len(version) > 16:
                        version = version[:13] + "..."
                    if len(publisher) > 30:
                        publisher = publisher[:27] + "..."
                    output_lines.append(
                        f"    {name:<40} {version:<18} {publisher}"
                    )
                output_lines.append("")

            # ---- Flag interesting software ----
            interesting = self._identify_interesting(all_software)
            structured["interesting_software"] = interesting

            if interesting:
                output_lines.append(
                    f"[!] Interesting Software Found: {len(interesting)}"
                )
                output_lines.append("=" * 60)
                output_lines.append("")

                # Group by category
                by_category: dict[str, list[dict[str, Any]]] = {}
                for item in interesting:
                    cat = item.get("category", "other")
                    by_category.setdefault(cat, []).append(item)

                category_labels = {
                    "runtime": "Runtime Environments",
                    "web_server": "Web/Application Servers",
                    "database": "Databases",
                    "remote_access": "Remote Access Tools",
                    "password_manager": "Password Managers",
                    "security_tool": "Security Tools",
                    "development": "Development Tools",
                    "virtualization": "Virtualization",
                    "container": "Container Tools",
                    "other": "Other",
                }

                for cat, items in by_category.items():
                    label = category_labels.get(cat, cat.title())
                    output_lines.append(f"  [{label}]")
                    for item in items:
                        output_lines.append(
                            f"    - {item['name']} "
                            f"v{item.get('version', 'N/A')}"
                        )
                        output_lines.append(
                            f"      Reason: {item.get('reason', 'N/A')}"
                        )
                    output_lines.append("")
            else:
                output_lines.append(
                    "[*] No particularly interesting software detected"
                )
                output_lines.append("")

            # ---- Summary statistics ----
            structured["summary"] = {
                "total_software": len(all_software),
                "interesting_count": len(interesting),
                "categories_found": list(
                    {i.get("category", "other") for i in interesting}
                ),
            }

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Software enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("=" * 70)
        output_lines.append("  SOFTWARE ENUMERATION COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)

        # Determine recommended modules based on findings
        next_modules: list[str] = []
        categories_found = {i.get("category") for i in interesting}
        if "remote_access" in categories_found:
            next_modules.append("harvest/files/credential_files")
        if "password_manager" in categories_found:
            next_modules.append("harvest/files/keepass")
        if "database" in categories_found:
            next_modules.append("recon/services")

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1518"],
            next_recommended=next_modules,
            start_time=start_time,
            end_time=end_time,
        )

    async def cleanup(self, session: Any) -> bool:
        """No cleanup needed — read-only enumeration."""
        return True

    # ======================================================================
    # Data collection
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

    async def _enumerate_registry_key(
        self, session: Any, key_path: str, source: str = ""
    ) -> list[dict[str, str]]:
        """Query a registry Uninstall key and parse all sub-key entries.

        Args:
            session: Active session.
            key_path: Full registry path to the Uninstall key.
            source: Label identifying the registry hive (for dedup tracking).

        Returns:
            List of software dicts with keys: name, version, publisher,
            install_date, install_location, source, uninstall_string.
        """
        software: list[dict[str, str]] = []

        safe_key_path = sanitize_command_arg(key_path)
        stdout, _, rc = await self._exec(
            session, f'reg query "{safe_key_path}" /s'
        )
        if rc != 0 or not stdout.strip():
            return software

        # Parse registry output.  Format:
        #
        # HKLM\SOFTWARE\...\Uninstall\{GUID}
        #     DisplayName    REG_SZ    Some Application
        #     DisplayVersion REG_SZ    1.2.3
        #     Publisher      REG_SZ    Acme Corp
        #     ...
        #
        # Each subkey block starts with the full key path (no leading whitespace).

        current_entry: dict[str, str] = {}

        for line in stdout.splitlines():
            # New subkey starts (no leading whitespace, contains registry path)
            if line and not line[0].isspace() and "\\" in line:
                # Save the previous entry if it has a name
                if current_entry.get("name"):
                    current_entry["source"] = source
                    software.append(current_entry)
                current_entry = {}
                continue

            # Value line (indented): "    ValueName    REG_TYPE    Data"
            stripped = line.strip()
            if not stripped:
                continue

            # Parse "ValueName    REG_SZ    Data" or "ValueName    REG_DWORD    0xNN"
            parts = stripped.split(None, 2)
            if len(parts) < 3:
                continue

            value_name = parts[0]
            # parts[1] is the type (REG_SZ, REG_DWORD, etc.)
            value_data = parts[2]

            if value_name == "DisplayName":
                current_entry["name"] = value_data
            elif value_name == "DisplayVersion":
                current_entry["version"] = value_data
            elif value_name == "Publisher":
                current_entry["publisher"] = value_data
            elif value_name == "InstallDate":
                current_entry["install_date"] = self._format_install_date(
                    value_data
                )
            elif value_name == "InstallLocation":
                current_entry["install_location"] = value_data
            elif value_name == "UninstallString":
                current_entry["uninstall_string"] = value_data
            elif value_name == "QuietUninstallString":
                current_entry["quiet_uninstall_string"] = value_data
            elif value_name == "InstallSource":
                current_entry["install_source"] = value_data

        # Don't forget the last entry
        if current_entry.get("name"):
            current_entry["source"] = source
            software.append(current_entry)

        return software

    @staticmethod
    def _format_install_date(raw_date: str) -> str:
        """Convert an install date from registry format (YYYYMMDD) to
        a human-readable ISO format."""
        raw_date = raw_date.strip()
        if re.match(r"^\d{8}$", raw_date):
            return f"{raw_date[:4]}-{raw_date[4:6]}-{raw_date[6:8]}"
        return raw_date

    @staticmethod
    def _deduplicate(software: list[dict[str, str]]) -> list[dict[str, str]]:
        """Remove duplicate entries based on name and version."""
        seen: set[str] = set()
        unique: list[dict[str, str]] = []

        for sw in software:
            name = sw.get("name", "").strip().lower()
            version = sw.get("version", "").strip().lower()
            dedup_key = f"{name}||{version}"

            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            unique.append(sw)

        return unique

    # ======================================================================
    # Interesting software identification
    # ======================================================================

    @staticmethod
    def _identify_interesting(
        software: list[dict[str, str]],
    ) -> list[dict[str, Any]]:
        """Cross-reference installed software against the interesting
        software patterns and return detailed matches.

        Returns:
            List of dicts with keys: name, version, publisher, category,
            reason, matched_rule.
        """
        interesting: list[dict[str, Any]] = []
        matched_rules: set[str] = set()

        for sw in software:
            sw_name = sw.get("name", "")
            if not sw_name:
                continue

            name_lower = sw_name.lower()
            publisher_lower = sw.get("publisher", "").lower()

            for rule_name, rule in INTERESTING_SOFTWARE.items():
                if rule_name in matched_rules:
                    # Allow multiple matches for different software
                    # but not the same rule on the same software
                    pass

                pattern = rule["pattern"]
                if re.search(pattern, name_lower) or re.search(
                    pattern, publisher_lower
                ):
                    # Check if this specific software was already flagged
                    # by this rule
                    match_key = f"{name_lower}||{rule_name}"
                    if match_key in matched_rules:
                        continue
                    matched_rules.add(match_key)

                    interesting.append(
                        {
                            "name": sw_name,
                            "version": sw.get("version", ""),
                            "publisher": sw.get("publisher", ""),
                            "install_location": sw.get(
                                "install_location", ""
                            ),
                            "category": rule["category"],
                            "reason": rule["reason"],
                            "matched_rule": rule_name,
                        }
                    )

        # Sort by category, then name
        category_order = {
            "password_manager": 0,
            "remote_access": 1,
            "database": 2,
            "web_server": 3,
            "runtime": 4,
            "security_tool": 5,
            "development": 6,
            "virtualization": 7,
            "container": 8,
        }
        interesting.sort(
            key=lambda x: (
                category_order.get(x.get("category", ""), 99),
                x.get("name", "").lower(),
            )
        )

        return interesting
