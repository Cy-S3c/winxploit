"""
winxploit.modules.recon.drivers - Loaded Driver Enumeration
============================================================

Enumerates all loaded drivers on the target Windows host, identifies
third-party (non-Microsoft) drivers, collects file hashes, and flags
kernel-mode drivers that could be targets for Bring Your Own Vulnerable
Driver (BYOVD) attacks.

MITRE ATT&CK: T1082 (System Information Discovery)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import csv
import io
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

# Known Microsoft driver path prefixes (used to classify first-party drivers)
_MICROSOFT_PATH_PATTERNS: list[str] = [
    "\\systemroot\\system32\\drivers\\",
    "\\windows\\system32\\drivers\\",
    "c:\\windows\\system32\\drivers\\",
    "\\??\\c:\\windows\\system32\\drivers\\",
]

# Known Microsoft publisher strings (case-insensitive partial matches)
_MICROSOFT_PUBLISHERS: list[str] = [
    "microsoft",
    "windows",
]


class DriverEnumeration(BaseModule):
    """Enumerate loaded drivers and identify third-party / vulnerable drivers.

    Collects all loaded drivers via ``driverquery``, classifies them as
    Microsoft-signed or third-party, retrieves SHA-256 file hashes for
    third-party drivers, and flags kernel-mode drivers as potential BYOVD
    targets.
    """

    name = "recon/drivers"
    description = "Enumerate loaded drivers and identify BYOVD targets"
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1082/",
        "https://www.loldrivers.io/",
        "https://learn.microsoft.com/en-us/windows-hardware/drivers/",
    ]
    mitre_attack = ["T1082"]
    target_os = ["Windows 10", "Windows 11", "Windows Server 2016",
                 "Windows Server 2019", "Windows Server 2022"]
    required_privileges = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation events for driverquery.exe, certutil.exe"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # ------------------------------------------------------------------
    # Options
    # ------------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for this module."""
        self.register_option(
            name="COLLECT_HASHES",
            description="Collect SHA-256 hashes of third-party driver files",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="MAX_HASH_CHECKS",
            description="Maximum number of driver files to hash (0=unlimited)",
            option_type=OptionType.INTEGER,
            required=False,
            default=30,
        )
        self.register_option(
            name="USE_WMI_FALLBACK",
            description="Use WMI as fallback if driverquery fails",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ------------------------------------------------------------------
    # check()
    # ------------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that driver enumeration is possible."""
        try:
            result = await session.execute("driverquery /fo csv /nh 2>nul")
            if result.return_code == 0 and result.stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Driver enumeration via driverquery is available.",
                )
            return CheckResult.not_vulnerable(
                details="driverquery command is not available or returned no results.",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Command execution failed: {exc}",
            )

    # ------------------------------------------------------------------
    # run()
    # ------------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute driver enumeration and vulnerability analysis."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  LOADED DRIVER ENUMERATION")
        output_lines.append("=" * 70)

        try:
            # --- Enumerate all drivers ---
            all_drivers = await self._enum_drivers(session)
            if not all_drivers and self.get_option("USE_WMI_FALLBACK"):
                all_drivers = await self._enum_drivers_wmi(session)

            structured["all_drivers"] = all_drivers
            output_lines.append("")
            output_lines.append(f"[*] Total drivers found: {len(all_drivers)}")

            # --- Classify drivers ---
            third_party = self._identify_third_party(all_drivers)
            kernel_mode = self._identify_kernel_mode(all_drivers)

            structured["third_party_drivers"] = third_party
            structured["kernel_mode_drivers"] = kernel_mode

            output_lines.append(f"[*] Third-party drivers:  {len(third_party)}")
            output_lines.append(f"[*] Kernel-mode drivers:  {len(kernel_mode)}")

            # --- Collect hashes ---
            driver_hashes: dict[str, str] = {}
            if self.get_option("COLLECT_HASHES") and third_party:
                driver_hashes = await self._collect_hashes(session, third_party)

            structured["driver_hashes"] = driver_hashes

            # --- Format output ---
            if third_party:
                output_lines.append("")
                output_lines.extend(
                    self._format_third_party(third_party, driver_hashes)
                )

            if kernel_mode:
                output_lines.append("")
                output_lines.extend(self._format_kernel_mode(kernel_mode))

            # --- BYOVD candidates ---
            byovd_candidates = self._identify_byovd_candidates(
                third_party, kernel_mode
            )
            if byovd_candidates:
                structured["byovd_candidates"] = byovd_candidates
                output_lines.append("")
                output_lines.extend(self._format_byovd(byovd_candidates))

            # --- All drivers summary table ---
            output_lines.append("")
            output_lines.extend(self._format_all_drivers(all_drivers))

            # --- Hash summary ---
            if driver_hashes:
                output_lines.append("")
                output_lines.extend(self._format_hashes(driver_hashes))

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Driver enumeration failed: {exc}",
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
            mitre_techniques_used=["T1082"],
            start_time=start_time,
            end_time=end_time,
        )

    # ==================================================================
    # Enumeration helpers
    # ==================================================================

    async def _enum_drivers(self, session: Any) -> list[dict[str, Any]]:
        """Enumerate drivers using ``driverquery /v /fo csv``."""
        result = await session.execute("driverquery /v /fo csv 2>nul")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        return self._parse_csv_drivers(result.stdout)

    def _parse_csv_drivers(self, csv_output: str) -> list[dict[str, Any]]:
        """Parse CSV output from driverquery into driver dictionaries."""
        drivers: list[dict[str, Any]] = []

        cleaned = csv_output.strip()
        if cleaned.startswith("\ufeff"):
            cleaned = cleaned[1:]

        try:
            reader = csv.DictReader(io.StringIO(cleaned))
            for row in reader:
                driver = self._normalize_driver_row(row)
                if driver and driver.get("module_name"):
                    drivers.append(driver)
        except csv.Error:
            # Fallback: manual line-by-line parsing
            lines = cleaned.splitlines()
            if len(lines) < 2:
                return drivers

            try:
                header_reader = csv.reader(io.StringIO(lines[0]))
                headers = next(header_reader)
            except (csv.Error, StopIteration):
                return drivers

            for line in lines[1:]:
                if not line.strip():
                    continue
                try:
                    row_reader = csv.reader(io.StringIO(line))
                    values = next(row_reader)
                    if len(values) == len(headers):
                        row_dict = dict(zip(headers, values))
                        driver = self._normalize_driver_row(row_dict)
                        if driver and driver.get("module_name"):
                            drivers.append(driver)
                except (csv.Error, StopIteration):
                    continue

        return drivers

    async def _enum_drivers_wmi(self, session: Any) -> list[dict[str, Any]]:
        """Fallback: enumerate drivers using WMI via wmic."""
        cmd = (
            "wmic sysdriver get Caption,Description,PathName,"
            "ServiceType,State,StartMode /format:csv 2>nul"
        )
        result = await session.execute(cmd)
        if result.return_code != 0 or not result.stdout.strip():
            return []

        drivers: list[dict[str, Any]] = []
        cleaned = result.stdout.strip()
        if cleaned.startswith("\ufeff"):
            cleaned = cleaned[1:]

        # wmic CSV output sometimes has blank lines
        lines = [l for l in cleaned.splitlines() if l.strip()]
        if len(lines) < 2:
            return drivers

        try:
            reader = csv.DictReader(io.StringIO("\n".join(lines)))
            for row in reader:
                driver: dict[str, Any] = {}

                caption = row.get("Caption", "").strip()
                if not caption:
                    continue

                driver["module_name"] = caption
                driver["display_name"] = caption
                driver["description"] = row.get("Description", "").strip()
                driver["file_path"] = row.get("PathName", "").strip()
                driver["service_type"] = row.get("ServiceType", "").strip()
                driver["state"] = row.get("State", "").strip()
                driver["start_mode"] = row.get("StartMode", "").strip()

                # Classify driver type from service_type
                svc_type = driver["service_type"].lower()
                if "kernel" in svc_type:
                    driver["driver_type"] = "Kernel"
                elif "file system" in svc_type:
                    driver["driver_type"] = "File System"
                else:
                    driver["driver_type"] = svc_type or "Unknown"

                drivers.append(driver)

        except csv.Error:
            pass

        return drivers

    @staticmethod
    def _normalize_driver_row(row: dict[str, str]) -> dict[str, Any]:
        """Normalize a driverquery CSV row into a standard driver dictionary."""
        driver: dict[str, Any] = {}

        # Map known header variations
        key_map: dict[str, list[str]] = {
            "module_name": ["Module Name", "ModuleName", "module name"],
            "display_name": ["Display Name", "DisplayName", "display name"],
            "description": ["Description", "description"],
            "driver_type": ["Driver Type", "DriverType", "driver type", "Type"],
            "start_mode": ["Start Mode", "StartMode", "start mode"],
            "state": ["State", "state", "Status"],
            "status": ["Status", "status"],
            "accept_stop": ["Accept Stop", "AcceptStop"],
            "accept_pause": ["Accept Pause", "AcceptPause"],
            "paged_pool": ["Paged Pool(bytes)", "PagedPool", "Paged Pool"],
            "bss": ["BSS(bytes)", "BSS"],
            "link_date": ["Link Date", "LinkDate", "link date"],
            "file_path": ["Path", "path", "PathName", "Init(bytes)"],
        }

        for canonical, alternatives in key_map.items():
            for alt in alternatives:
                if alt in row and row[alt]:
                    driver[canonical] = row[alt].strip()
                    break

        return driver

    @staticmethod
    def _identify_third_party(drivers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Identify third-party (non-Microsoft) drivers.

        Classification is based on file path and link date heuristics.
        """
        third_party: list[dict[str, Any]] = []

        for driver in drivers:
            module_name = driver.get("module_name", "").lower()
            display_name = driver.get("display_name", "").lower()
            description = driver.get("description", "").lower()
            file_path = driver.get("file_path", "").lower()

            # Check if this looks like a Microsoft driver
            is_microsoft = False

            for publisher in _MICROSOFT_PUBLISHERS:
                if (
                    publisher in display_name
                    or publisher in description
                    or publisher in module_name
                ):
                    is_microsoft = True
                    break

            # Drivers in standard system32\drivers path with known Microsoft
            # naming are likely first-party
            if not is_microsoft and file_path:
                for ms_path in _MICROSOFT_PATH_PATTERNS:
                    if file_path.startswith(ms_path):
                        # In standard path, but check if it looks third-party
                        # by examining the display name / description
                        is_microsoft = True
                        break

            if not is_microsoft:
                third_party.append(driver)

        return third_party

    @staticmethod
    def _identify_kernel_mode(drivers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Identify kernel-mode drivers from the driver list."""
        kernel: list[dict[str, Any]] = []

        for driver in drivers:
            dtype = driver.get("driver_type", "").lower()
            svc_type = driver.get("service_type", "").lower()

            if "kernel" in dtype or "kernel" in svc_type:
                kernel.append(driver)

        return kernel

    @staticmethod
    def _identify_byovd_candidates(
        third_party: list[dict[str, Any]],
        kernel_mode: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Identify potential BYOVD targets: third-party kernel-mode drivers.

        These are non-Microsoft kernel-mode drivers that could be
        vulnerable to exploitation.
        """
        # Build set of third-party module names for fast lookup
        tp_names = {d.get("module_name", "").lower() for d in third_party}

        candidates: list[dict[str, Any]] = []
        for driver in kernel_mode:
            module = driver.get("module_name", "").lower()
            if module in tp_names:
                candidates.append(driver)

        return candidates

    async def _collect_hashes(
        self,
        session: Any,
        drivers: list[dict[str, Any]],
    ) -> dict[str, str]:
        """Collect SHA-256 hashes of driver files using ``certutil``."""
        hashes: dict[str, str] = {}
        max_checks = self.get_option("MAX_HASH_CHECKS") or 0
        check_count = 0

        for driver in drivers:
            file_path = driver.get("file_path", "").strip()
            if not file_path:
                # Try to construct path from module name
                module_name = driver.get("module_name", "").strip()
                if module_name:
                    file_path = f"C:\\Windows\\System32\\drivers\\{module_name}.sys"
                else:
                    continue

            # Normalize path
            file_path = _normalize_driver_path(file_path)
            if not file_path:
                continue

            check_count += 1
            if max_checks and check_count > max_checks:
                break

            safe_path = sanitize_command_arg(file_path)
            cmd = f'certutil -hashfile "{safe_path}" SHA256 2>nul'
            result = await session.execute(cmd)
            if result.return_code == 0 and result.stdout.strip():
                hash_value = self._parse_certutil_hash(result.stdout)
                if hash_value:
                    hashes[file_path] = hash_value

        return hashes

    @staticmethod
    def _parse_certutil_hash(output: str) -> str | None:
        """Extract the SHA-256 hash from ``certutil -hashfile`` output.

        certutil output looks like::

            SHA256 hash of file.sys:
            a1b2c3d4e5f6...
            CertUtil: -hashfile command completed successfully.
        """
        lines = output.strip().splitlines()
        for line in lines:
            line = line.strip()
            # Skip header and footer
            if line.lower().startswith("sha256") or line.lower().startswith("certutil"):
                continue
            # Hash is a hex string of 64 characters
            cleaned = line.replace(" ", "")
            if re.match(r"^[0-9a-fA-F]{64}$", cleaned):
                return cleaned.lower()
        return None

    # ==================================================================
    # Formatting helpers
    # ==================================================================

    @staticmethod
    def _format_all_drivers(drivers: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] ALL LOADED DRIVERS", "-" * 40]
        if not drivers:
            lines.append("    No drivers found")
            return lines

        lines.append(f"    {'Module Name':<25} {'Type':<15} {'State':<12} {'Start Mode'}")
        lines.append(f"    {'-'*24:<25} {'-'*14:<15} {'-'*11:<12} {'-'*10}")
        for d in drivers:
            lines.append(
                f"    {d.get('module_name', 'N/A')[:24]:<25} "
                f"{d.get('driver_type', 'N/A')[:14]:<15} "
                f"{d.get('state', 'N/A')[:11]:<12} "
                f"{d.get('start_mode', 'N/A')}"
            )
        return lines

    @staticmethod
    def _format_third_party(
        drivers: list[dict[str, Any]],
        hashes: dict[str, str],
    ) -> list[str]:
        lines = ["[!] THIRD-PARTY DRIVERS", "-" * 40]
        if not drivers:
            lines.append("    No third-party drivers detected")
            return lines
        for d in drivers:
            lines.append(f"    Module:      {d.get('module_name', 'N/A')}")
            lines.append(f"    Display:     {d.get('display_name', 'N/A')}")
            lines.append(f"    Description: {d.get('description', 'N/A')}")
            lines.append(f"    Type:        {d.get('driver_type', 'N/A')}")
            lines.append(f"    State:       {d.get('state', 'N/A')}")
            lines.append(f"    Start Mode:  {d.get('start_mode', 'N/A')}")

            # Show hash if available
            file_path = d.get("file_path", "")
            if not file_path:
                module_name = d.get("module_name", "").strip()
                if module_name:
                    file_path = f"C:\\Windows\\System32\\drivers\\{module_name}.sys"
            normalized = _normalize_driver_path(file_path)
            if normalized and normalized in hashes:
                lines.append(f"    SHA-256:     {hashes[normalized]}")

            if d.get("link_date"):
                lines.append(f"    Link Date:   {d['link_date']}")
            lines.append("")
        return lines

    @staticmethod
    def _format_kernel_mode(drivers: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] KERNEL-MODE DRIVERS", "-" * 40]
        lines.append(f"    Total kernel-mode drivers: {len(drivers)}")
        if len(drivers) <= 30:
            for d in drivers:
                lines.append(f"    - {d.get('module_name', 'N/A')}: {d.get('display_name', 'N/A')}")
        else:
            for d in drivers[:20]:
                lines.append(f"    - {d.get('module_name', 'N/A')}: {d.get('display_name', 'N/A')}")
            lines.append(f"    ... and {len(drivers) - 20} more")
        return lines

    @staticmethod
    def _format_byovd(candidates: list[dict[str, Any]]) -> list[str]:
        lines = [
            "[!] POTENTIAL BYOVD TARGETS (Third-Party Kernel Drivers)",
            "-" * 40,
        ]
        if not candidates:
            lines.append("    No BYOVD candidates identified")
            return lines
        lines.append(
            "    These third-party kernel-mode drivers may be vulnerable."
        )
        lines.append(
            "    Cross-reference with https://www.loldrivers.io/ for known exploits."
        )
        lines.append("")
        for d in candidates:
            lines.append(f"    Module:      {d.get('module_name', 'N/A')}")
            lines.append(f"    Display:     {d.get('display_name', 'N/A')}")
            lines.append(f"    Description: {d.get('description', 'N/A')}")
            lines.append(f"    Type:        {d.get('driver_type', 'N/A')}")
            lines.append(f"    State:       {d.get('state', 'N/A')}")
            lines.append("")
        return lines

    @staticmethod
    def _format_hashes(hashes: dict[str, str]) -> list[str]:
        lines = ["[*] DRIVER FILE HASHES (SHA-256)", "-" * 40]
        for path, hash_val in hashes.items():
            lines.append(f"    {path}")
            lines.append(f"      {hash_val}")
        return lines


# ======================================================================
# Module-level utilities
# ======================================================================


def _normalize_driver_path(path: str) -> str | None:
    """Normalize a driver file path for consistent lookups.

    Handles ``\\SystemRoot\\`` prefix, ``\\??\\`` prefix, and ensures
    proper drive letter casing.

    Returns ``None`` if the path is empty or unparseable.
    """
    if not path or not path.strip():
        return None

    p = path.strip()

    # Replace \\SystemRoot\\ with C:\\Windows\\
    p = re.sub(r"(?i)^\\\\?systemroot\\?", "C:\\\\Windows\\\\", p)
    p = re.sub(r"(?i)^\\SystemRoot\\", "C:\\\\Windows\\\\", p)

    # Remove \\?\\ prefix
    p = re.sub(r"^\\\?\?\\", "", p)

    # Ensure the path looks like a valid file path
    if not p or len(p) < 3:
        return None

    return p
