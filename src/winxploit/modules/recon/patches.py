"""
winxploit.modules.recon.patches - Patch Enumeration for WES-NG Integration
===========================================================================

Enumerates installed Windows hotfixes / updates and prepares data for
integration with `WES-NG <https://github.com/bitsadmin/wesng>`_ (Windows
Exploit Suggester - Next Generation).

The module:

1. Captures the **full raw ``systeminfo`` output** — this is the primary
   input format for WES-NG.
2. Parses individual hotfixes from ``wmic qfe list`` for structured
   reporting.
3. Computes **days since last patch** as a quick indicator of patch
   hygiene.

MITRE ATT&CK: T1082 (System Information Discovery)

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
from winxploit.utils.locale import parse_systeminfo, sanitize_command_arg


class Patches(BaseModule):
    """Enumerate installed Windows patches / hotfixes and store raw
    ``systeminfo`` output for downstream WES-NG analysis.
    """

    # -- Module metadata ----------------------------------------------------

    name = "recon/patches"
    description = (
        "Enumerate installed hotfixes, compute patch freshness, "
        "and capture systeminfo output for WES-NG integration"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1082/",
        "https://github.com/bitsadmin/wesng",
    ]
    mitre_attack = ["T1082"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation (systeminfo, wmic)"]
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
            name="TIMEOUT",
            description="Timeout for systeminfo (can be slow on some systems)",
            option_type=OptionType.INTEGER,
            required=False,
            default=60,
        )
        self.register_option(
            name="SAVE_SYSTEMINFO",
            description="Store raw systeminfo output in structured_data for WES-NG",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify that systeminfo is accessible."""
        try:
            stdout, _, rc = await self._exec(session, "systeminfo /fo csv")
            if rc == 0 and stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="systeminfo command is available",
                )
            return CheckResult.not_vulnerable(
                details="systeminfo command failed or returned empty output",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(details=f"Check failed: {exc}")

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate patches and capture systeminfo output."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  WINXPLOIT PATCH ENUMERATION")
        output_lines.append("=" * 70)
        output_lines.append("")

        try:
            # ---- Capture raw systeminfo ----
            systeminfo_raw = await self._collect_systeminfo(session)
            if self.get_option("SAVE_SYSTEMINFO"):
                structured["systeminfo_raw"] = systeminfo_raw

            if not systeminfo_raw:
                output_lines.append(
                    "[!] WARNING: systeminfo returned empty output"
                )
                output_lines.append(
                    "    WES-NG integration will not be available"
                )
                output_lines.append("")

            # Extract OS info from systeminfo for context
            os_name = self._extract_field(systeminfo_raw, "OS Name")
            os_version = self._extract_field(systeminfo_raw, "OS Version")
            if os_name:
                output_lines.append(f"[*] OS: {os_name}")
            if os_version:
                output_lines.append(f"[*] Version: {os_version}")
            output_lines.append("")

            # ---- Enumerate hotfixes via wmic ----
            hotfixes = await self._collect_hotfixes(session)
            structured["hotfixes"] = hotfixes

            output_lines.append(f"[*] Installed Hotfixes: {len(hotfixes)}")
            output_lines.append("-" * 50)

            if hotfixes:
                # Sort by install date (newest first)
                sorted_fixes = sorted(
                    hotfixes,
                    key=lambda h: h.get("installed_on_parsed", ""),
                    reverse=True,
                )

                output_lines.append(
                    f"    {'KB ID':<15} {'Type':<20} {'Installed On':<15} "
                    f"{'Installed By'}"
                )
                output_lines.append(
                    f"    {'-' * 14:<15} {'-' * 19:<20} {'-' * 14:<15} "
                    f"{'-' * 20}"
                )

                for fix in sorted_fixes:
                    kb = fix.get("hotfix_id", "N/A")
                    desc = fix.get("description", "N/A")
                    date = fix.get("installed_on", "N/A")
                    by = fix.get("installed_by", "N/A")
                    output_lines.append(
                        f"    {kb:<15} {desc:<20} {date:<15} {by}"
                    )

                output_lines.append("")

                # ---- Patch freshness analysis ----
                last_patch_date, days_since = self._compute_patch_freshness(
                    hotfixes
                )
                structured["last_patch_date"] = (
                    last_patch_date if last_patch_date else "Unknown"
                )
                structured["days_since_patch"] = days_since

                if last_patch_date:
                    output_lines.append(
                        f"[*] Last Patch Date: {last_patch_date}"
                    )
                    if days_since is not None:
                        output_lines.append(
                            f"[*] Days Since Last Patch: {days_since}"
                        )
                        if days_since > 180:
                            output_lines.append(
                                "[!] CRITICAL: System is severely out of date "
                                f"({days_since} days since last patch)"
                            )
                        elif days_since > 90:
                            output_lines.append(
                                "[!] WARNING: System is significantly out of date "
                                f"({days_since} days since last patch)"
                            )
                        elif days_since > 30:
                            output_lines.append(
                                "[*] System is moderately out of date "
                                f"({days_since} days since last patch)"
                            )
                        else:
                            output_lines.append(
                                "[*] System appears to be relatively up to date"
                            )
                else:
                    structured["last_patch_date"] = "Unknown"
                    structured["days_since_patch"] = None
                    output_lines.append(
                        "[*] Could not determine last patch date"
                    )

                output_lines.append("")

                # ---- Hotfix statistics ----
                desc_counts: dict[str, int] = {}
                for fix in hotfixes:
                    desc = fix.get("description", "Unknown")
                    desc_counts[desc] = desc_counts.get(desc, 0) + 1

                if desc_counts:
                    output_lines.append("[*] Hotfix Type Distribution:")
                    for desc, count in sorted(
                        desc_counts.items(), key=lambda x: x[1], reverse=True
                    ):
                        output_lines.append(f"    {desc:<30} {count}")
                    output_lines.append("")

            else:
                structured["last_patch_date"] = "Unknown"
                structured["days_since_patch"] = None
                output_lines.append("    No hotfixes found via wmic qfe")
                output_lines.append("")

                # Try to extract from systeminfo as fallback
                si_hotfixes = self._parse_systeminfo_hotfixes(systeminfo_raw)
                if si_hotfixes:
                    output_lines.append(
                        f"[*] Found {len(si_hotfixes)} hotfix(es) "
                        f"from systeminfo output:"
                    )
                    for kb in si_hotfixes:
                        output_lines.append(f"    - {kb}")
                    structured["hotfixes_from_systeminfo"] = si_hotfixes
                    output_lines.append("")

            # ---- WES-NG readiness ----
            output_lines.append("[*] WES-NG Integration")
            output_lines.append("-" * 50)
            if systeminfo_raw:
                output_lines.append(
                    "    Raw systeminfo output captured and stored in "
                    "structured_data['systeminfo_raw']"
                )
                output_lines.append(
                    "    Feed this to WES-NG: "
                    "python wes.py --update && python wes.py systeminfo.txt"
                )
            else:
                output_lines.append(
                    "    [!] systeminfo output not available — "
                    "WES-NG analysis not possible"
                )

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Patch enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("")
        output_lines.append("=" * 70)
        output_lines.append("  PATCH ENUMERATION COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)

        next_modules = ["recon/software"]
        days = structured.get("days_since_patch")
        if days is not None and days > 90:
            next_modules.insert(0, "escalate/kernel/exploit_suggester")

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1082"],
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

    async def _collect_systeminfo(self, session: Any) -> str:
        """Capture the full ``systeminfo`` output."""
        stdout, _, rc = await self._exec(session, "systeminfo")
        if rc == 0 and stdout.strip():
            return stdout
        return ""

    async def _collect_hotfixes(self, session: Any) -> list[dict[str, str]]:
        """Enumerate hotfixes via ``wmic qfe list full /format:csv``."""
        hotfixes: list[dict[str, str]] = []

        stdout, _, rc = await self._exec(
            session, "wmic qfe list full /format:csv"
        )
        if rc != 0 or not stdout.strip():
            # Fallback: try wmic qfe list with default format
            return await self._collect_hotfixes_fallback(session)

        lines = stdout.strip().splitlines()

        # Find the header row
        header_idx = None
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped and "HotFixID" in stripped:
                header_idx = i
                break

        if header_idx is None:
            return await self._collect_hotfixes_fallback(session)

        headers = [h.strip() for h in lines[header_idx].split(",")]

        for line in lines[header_idx + 1 :]:
            line = line.strip()
            if not line:
                continue

            fields = line.split(",")
            # wmic csv prepends Node column
            if len(fields) > len(headers):
                fields = fields[len(fields) - len(headers) :]
            if len(fields) < len(headers):
                continue

            fix: dict[str, str] = {}
            for header, value in zip(headers, fields):
                header_clean = header.strip()
                value_clean = value.strip()

                if header_clean == "HotFixID":
                    fix["hotfix_id"] = value_clean
                elif header_clean == "Description":
                    fix["description"] = value_clean
                elif header_clean == "InstalledOn":
                    fix["installed_on"] = value_clean
                    fix["installed_on_parsed"] = self._normalize_date(
                        value_clean
                    )
                elif header_clean == "InstalledBy":
                    fix["installed_by"] = value_clean
                elif header_clean == "Caption":
                    fix["caption"] = value_clean
                elif header_clean == "CSName":
                    fix["hostname"] = value_clean
                elif header_clean == "FixComments":
                    fix["comments"] = value_clean
                elif header_clean == "ServicePackInEffect":
                    fix["service_pack"] = value_clean
                elif header_clean == "Status":
                    fix["status"] = value_clean

            if fix.get("hotfix_id"):
                hotfixes.append(fix)

        return hotfixes

    async def _collect_hotfixes_fallback(
        self, session: Any
    ) -> list[dict[str, str]]:
        """Fallback hotfix enumeration using ``wmic qfe get``."""
        hotfixes: list[dict[str, str]] = []

        stdout, _, rc = await self._exec(
            session,
            "wmic qfe get HotFixID,Description,InstalledOn,InstalledBy /format:list",
        )
        if rc != 0 or not stdout.strip():
            return hotfixes

        # Parse key=value blocks separated by blank lines
        current: dict[str, str] = {}
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                if current.get("hotfix_id"):
                    hotfixes.append(current)
                current = {}
                continue

            if "=" not in line:
                continue

            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()

            if key == "HotFixID":
                current["hotfix_id"] = value
            elif key == "Description":
                current["description"] = value
            elif key == "InstalledOn":
                current["installed_on"] = value
                current["installed_on_parsed"] = self._normalize_date(value)
            elif key == "InstalledBy":
                current["installed_by"] = value

        # Don't forget the last block
        if current.get("hotfix_id"):
            hotfixes.append(current)

        return hotfixes

    # ======================================================================
    # Parsing and analysis helpers
    # ======================================================================

    @staticmethod
    def _extract_field(systeminfo_output: str, field_name: str) -> str:
        """Extract a named field value from systeminfo output.

        Uses locale-aware :func:`parse_systeminfo` for known fields,
        then falls back to raw line matching for others.
        """
        if not systeminfo_output:
            return ""

        # Use locale-aware parser for known fields
        field_lower = field_name.lower()
        if field_lower in ("os name",):
            si = parse_systeminfo(systeminfo_output)
            if si.os_name:
                return si.os_name
        elif field_lower in ("os version",):
            si = parse_systeminfo(systeminfo_output)
            if si.os_version:
                return si.os_version
        elif field_lower in ("host name", "hostname"):
            si = parse_systeminfo(systeminfo_output)
            if si.hostname:
                return si.hostname

        # Fallback: raw line matching
        for line in systeminfo_output.splitlines():
            line = line.strip()
            if line.lower().startswith(field_lower):
                _, _, value = line.partition(":")
                return value.strip()
        return ""

    @staticmethod
    def _normalize_date(date_str: str) -> str:
        """Attempt to normalize a date string to ISO format (YYYY-MM-DD).

        Handles common Windows date formats:
        - M/D/YYYY (US locale)
        - D/M/YYYY (other locales)
        - MM/DD/YYYY
        - YYYY-MM-DD (already ISO)
        - YYYYMMDD (compact)
        """
        date_str = date_str.strip()
        if not date_str:
            return ""

        # Already ISO
        if re.match(r"^\d{4}-\d{2}-\d{2}$", date_str):
            return date_str

        # Compact YYYYMMDD
        if re.match(r"^\d{8}$", date_str):
            return f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:8]}"

        # M/D/YYYY or MM/DD/YYYY
        match = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", date_str)
        if match:
            month = int(match.group(1))
            day = int(match.group(2))
            year = int(match.group(3))
            # Heuristic: if month > 12, it's probably D/M/YYYY
            if month > 12:
                month, day = day, month
            try:
                return f"{year:04d}-{month:02d}-{day:02d}"
            except (ValueError, OverflowError):
                return date_str

        return date_str

    @staticmethod
    def _compute_patch_freshness(
        hotfixes: list[dict[str, str]],
    ) -> tuple[str | None, int | None]:
        """Find the most recent patch date and compute days since then.

        Returns:
            Tuple of (last_patch_date_str, days_since_patch) or
            (None, None) if no dates could be parsed.
        """
        latest_date: datetime | None = None
        latest_date_str: str | None = None

        for fix in hotfixes:
            iso_date = fix.get("installed_on_parsed", "")
            if not iso_date:
                continue

            try:
                parsed = datetime.strptime(iso_date, "%Y-%m-%d")
                parsed = parsed.replace(tzinfo=UTC)
                if latest_date is None or parsed > latest_date:
                    latest_date = parsed
                    latest_date_str = iso_date
            except ValueError:
                continue

        if latest_date is None:
            return None, None

        now = datetime.now(UTC)
        delta = now - latest_date
        return latest_date_str, delta.days

    @staticmethod
    def _parse_systeminfo_hotfixes(systeminfo_output: str) -> list[str]:
        """Extract KB IDs from systeminfo ``Hotfix(s)`` section as a
        fallback when wmic is not available.

        Uses :func:`parse_systeminfo` for locale-aware hotfix extraction,
        then falls back to manual parsing if needed.
        """
        if not systeminfo_output:
            return []

        # Use locale-aware parser first
        si = parse_systeminfo(systeminfo_output)
        if si.hotfixes:
            return si.hotfixes

        # Fallback: manual parsing for edge cases
        hotfixes: list[str] = []
        in_hotfix_section = False
        for line in systeminfo_output.splitlines():
            stripped = line.strip()

            if stripped.lower().startswith("hotfix(s)") or "correctif" in stripped.lower():
                in_hotfix_section = True
                continue

            if in_hotfix_section:
                # Hotfix lines are indented and look like:
                #     [01]: KB5034441
                kb_match = re.search(r"(KB\d+)", stripped, re.IGNORECASE)
                if kb_match:
                    hotfixes.append(kb_match.group(1).upper())
                elif stripped and not stripped.startswith("["):
                    # End of hotfix section (next field started)
                    if ":" in stripped and not stripped.startswith(" "):
                        in_hotfix_section = False

        return hotfixes
