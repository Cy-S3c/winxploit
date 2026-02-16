"""
winxploit.integrations.wesng - WES-NG Analyzer
================================================

Windows Exploit Suggester - Next Generation (WES-NG) integration for
identifying missing patches and applicable CVEs from raw ``systeminfo``
output.

The analyser ships with a built-in CVE database covering 50+ real
Windows CVEs from 2021--2026 spanning kernel exploits (CLFS, afd.sys,
Win32k, ntoskrnl), Print Spooler / PrintNightmare, LSASS, Active
Directory, MS-EFSR / PetitPotam, and ADCS attack-surface
vulnerabilities.

Usage
-----
::

    from winxploit.integrations.wesng import WESNGAnalyzer

    analyzer = WESNGAnalyzer()
    result = analyzer.analyze(systeminfo_text)

    for cve in result.missing_patches:
        print(f"{cve.cve_id} ({cve.severity}) - {cve.title}")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger("winxploit.integrations.wesng")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_DB_DIR: Final[Path] = Path.home() / ".winxploit" / "data"
_DEFAULT_DB_NAME: Final[str] = "wesng_db.json"

# Regular expressions used to parse ``systeminfo`` output
_RE_OS_NAME: Final[re.Pattern[str]] = re.compile(
    r"^OS Name:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_OS_VERSION: Final[re.Pattern[str]] = re.compile(
    r"^OS Version:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_OS_BUILD: Final[re.Pattern[str]] = re.compile(
    r"^OS Build Type:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_SYSTEM_TYPE: Final[re.Pattern[str]] = re.compile(
    r"^System Type:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_HOTFIX: Final[re.Pattern[str]] = re.compile(
    r"(KB\d{6,7})", re.IGNORECASE
)
_RE_HOSTNAME: Final[re.Pattern[str]] = re.compile(
    r"^Host Name:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_DOMAIN: Final[re.Pattern[str]] = re.compile(
    r"^Domain:\s+(.+)$", re.MULTILINE | re.IGNORECASE
)
_RE_BUILD_NUMBER: Final[re.Pattern[str]] = re.compile(
    r"(\d+\.\d+\.\d+(?:\.\d+)?)"
)

# Map architecture strings from systeminfo to canonical values
_ARCH_MAP: dict[str, str] = {
    "x64-based pc": "x64",
    "x86-based pc": "x86",
    "arm64-based pc": "ARM64",
    "x64": "x64",
    "x86": "x86",
    "arm64": "ARM64",
}

# Severity ordering for sorting
_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "Important": 1,
    "Moderate": 2,
    "Low": 3,
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SystemInfo:
    """Structured representation of parsed ``systeminfo`` output.

    Attributes:
        os_name:       Full OS name (e.g. ``"Microsoft Windows 10 Pro"``).
        os_version:    Version string (e.g. ``"10.0.19041 N/A Build 19041"``).
        os_build:      Extracted build number (e.g. ``"19041"``).
        architecture:  Normalised CPU architecture (``"x64"``, ``"x86"``, ``"ARM64"``).
        hotfixes:      List of installed hotfix KB identifiers.
        hostname:      Machine hostname.
        domain:        Domain or workgroup name.
    """

    os_name: str
    os_version: str
    os_build: str
    architecture: str
    hotfixes: list[str] = field(default_factory=list)
    hostname: str = ""
    domain: str = ""

    # -- Helpers -------------------------------------------------------------

    def is_server(self) -> bool:
        """Return ``True`` if the OS is a Windows Server edition."""
        return "server" in self.os_name.lower()

    def is_64bit(self) -> bool:
        """Return ``True`` if the architecture is 64-bit."""
        return self.architecture in ("x64", "ARM64")

    def major_build(self) -> int:
        """Extract the major build number as an integer.

        Returns:
            The numeric build number, or ``0`` if parsing fails.
        """
        # Build strings may be "19041" or "10.0.19041" or "10.0.19041.1234"
        parts = self.os_build.split(".")
        for part in reversed(parts):
            try:
                val = int(part)
                if val > 1000:
                    return val
            except ValueError:
                continue
        try:
            return int(parts[-1])
        except (ValueError, IndexError):
            return 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""
        return {
            "os_name": self.os_name,
            "os_version": self.os_version,
            "os_build": self.os_build,
            "architecture": self.architecture,
            "hotfixes": self.hotfixes,
            "hostname": self.hostname,
            "domain": self.domain,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SystemInfo:
        """Reconstruct a :class:`SystemInfo` from a dictionary."""
        return cls(
            os_name=data.get("os_name", ""),
            os_version=data.get("os_version", ""),
            os_build=data.get("os_build", ""),
            architecture=data.get("architecture", ""),
            hotfixes=data.get("hotfixes", []),
            hostname=data.get("hostname", ""),
            domain=data.get("domain", ""),
        )


@dataclass(slots=True)
class CVEEntry:
    """A single CVE record from the vulnerability database.

    Attributes:
        cve_id:            CVE identifier (e.g. ``"CVE-2021-34527"``).
        title:             Human-readable title.
        severity:          Microsoft severity rating.
        affected_product:  Product name or pattern to match against OS name.
        affected_builds:   List of build-number ranges or exact builds.
        fixed_in_kb:       KB article that patches this vulnerability.
        exploit_available: Whether a public exploit or PoC exists.
        description:       Detailed description of the vulnerability.
    """

    cve_id: str
    title: str
    severity: str  # Critical, Important, Moderate, Low
    affected_product: str
    affected_builds: list[str] = field(default_factory=list)
    fixed_in_kb: str = ""
    exploit_available: bool = False
    description: str = ""

    @property
    def severity_rank(self) -> int:
        """Numeric rank for severity (lower is more severe)."""
        return _SEVERITY_ORDER.get(self.severity, 99)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "severity": self.severity,
            "affected_product": self.affected_product,
            "affected_builds": self.affected_builds,
            "fixed_in_kb": self.fixed_in_kb,
            "exploit_available": self.exploit_available,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CVEEntry:
        """Reconstruct a :class:`CVEEntry` from a dictionary."""
        return cls(
            cve_id=data["cve_id"],
            title=data.get("title", ""),
            severity=data.get("severity", "Important"),
            affected_product=data.get("affected_product", ""),
            affected_builds=data.get("affected_builds", []),
            fixed_in_kb=data.get("fixed_in_kb", ""),
            exploit_available=data.get("exploit_available", False),
            description=data.get("description", ""),
        )


@dataclass(slots=True)
class WESNGResult:
    """Aggregated result from a WES-NG analysis run.

    Attributes:
        system_info:         Parsed system information.
        missing_patches:     CVEs for which no fixing KB was found installed.
        total_missing:       Total number of missing patches.
        critical_missing:    Number of Critical-severity missing patches.
        exploitable_missing: Number of missing patches with known public exploits.
    """

    system_info: SystemInfo
    missing_patches: list[CVEEntry] = field(default_factory=list)
    total_missing: int = 0
    critical_missing: int = 0
    exploitable_missing: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""
        return {
            "system_info": self.system_info.to_dict(),
            "missing_patches": [p.to_dict() for p in self.missing_patches],
            "total_missing": self.total_missing,
            "critical_missing": self.critical_missing,
            "exploitable_missing": self.exploitable_missing,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WESNGResult:
        """Reconstruct a :class:`WESNGResult` from a dictionary."""
        return cls(
            system_info=SystemInfo.from_dict(data["system_info"]),
            missing_patches=[
                CVEEntry.from_dict(p) for p in data.get("missing_patches", [])
            ],
            total_missing=data.get("total_missing", 0),
            critical_missing=data.get("critical_missing", 0),
            exploitable_missing=data.get("exploitable_missing", 0),
        )

    def summary(self) -> str:
        """Return a human-readable summary string."""
        lines: list[str] = [
            f"Host: {self.system_info.hostname} "
            f"({self.system_info.os_name})",
            f"Build: {self.system_info.os_build} "
            f"({self.system_info.architecture})",
            f"Installed hotfixes: {len(self.system_info.hotfixes)}",
            f"Missing patches: {self.total_missing}",
            f"  Critical: {self.critical_missing}",
            f"  Exploitable: {self.exploitable_missing}",
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in CVE database
# ---------------------------------------------------------------------------

_BUILTIN_CVE_DATABASE: list[dict[str, Any]] = [
    # -----------------------------------------------------------------------
    # Print Spooler / PrintNightmare
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-1675",
        "title": "Windows Print Spooler Remote Code Execution (PrintNightmare)",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "18363", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5003690",
        "exploit_available": True,
        "description": "Windows Print Spooler service improperly performs privileged file operations, allowing remote code execution with SYSTEM privileges via a crafted print driver."
    },
    {
        "cve_id": "CVE-2021-34527",
        "title": "Windows Print Spooler Remote Code Execution (PrintNightmare variant)",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "18363", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5004945",
        "exploit_available": True,
        "description": "The Windows Print Spooler service does not restrict access to the RpcAddPrinterDriverEx function, enabling authenticated attackers to execute arbitrary code with SYSTEM privileges."
    },
    {
        "cve_id": "CVE-2021-36958",
        "title": "Windows Print Spooler Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "18363", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5005565",
        "exploit_available": True,
        "description": "Additional variant of PrintNightmare allowing SYSTEM-level code execution through the Windows Print Spooler service when Point and Print is enabled."
    },
    # -----------------------------------------------------------------------
    # MS-EFSR / PetitPotam
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-36942",
        "title": "Windows LSA Spoofing Vulnerability (PetitPotam)",
        "severity": "Important",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5005568",
        "exploit_available": True,
        "description": "An unauthenticated attacker can coerce a domain controller to authenticate to an arbitrary server via the MS-EFSR (Encrypting File System Remote) protocol, enabling NTLM relay attacks."
    },
    # -----------------------------------------------------------------------
    # Kernel -- CLFS (Common Log File System)
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2022-24521",
        "title": "Windows CLFS Driver Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5012170",
        "exploit_available": True,
        "description": "An elevation of privilege vulnerability in the Windows Common Log File System driver allows an authenticated attacker to gain SYSTEM privileges through a specially crafted log file."
    },
    {
        "cve_id": "CVE-2022-37969",
        "title": "Windows CLFS Driver Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "22621", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5017308",
        "exploit_available": True,
        "description": "Elevation of privilege vulnerability in the Windows CLFS driver exploited in the wild, allowing local attackers to gain SYSTEM privileges."
    },
    {
        "cve_id": "CVE-2023-23376",
        "title": "Windows CLFS Driver Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "19045", "22000", "22621", "17763", "14393", "20348", "25398"],
        "fixed_in_kb": "KB5022834",
        "exploit_available": True,
        "description": "Zero-day CLFS driver vulnerability exploited in the wild, enabling authenticated attackers to escalate to SYSTEM privileges via crafted log file operations."
    },
    {
        "cve_id": "CVE-2023-28252",
        "title": "Windows CLFS Driver Elevation of Privilege (Nokoyawa)",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "19045", "22000", "22621", "17763", "14393", "20348", "25398"],
        "fixed_in_kb": "KB5025221",
        "exploit_available": True,
        "description": "Zero-day CLFS vulnerability used by Nokoyawa ransomware operators to escalate privileges from user to SYSTEM on target systems."
    },
    {
        "cve_id": "CVE-2024-49138",
        "title": "Windows CLFS Driver Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5048652",
        "exploit_available": True,
        "description": "Heap-based buffer overflow in the Windows Common Log File System driver allows local privilege escalation to SYSTEM."
    },
    # -----------------------------------------------------------------------
    # Kernel -- Win32k
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-1732",
        "title": "Win32k Elevation of Privilege Vulnerability",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "18363", "17763", "14393"],
        "fixed_in_kb": "KB4601319",
        "exploit_available": True,
        "description": "Win32k type confusion vulnerability in win32kfull.sys allowing local privilege escalation to SYSTEM, exploited in the wild by the BITTER APT group."
    },
    {
        "cve_id": "CVE-2022-21882",
        "title": "Win32k Elevation of Privilege Vulnerability",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5009543",
        "exploit_available": True,
        "description": "Win32k window manager vulnerability enabling local privilege escalation from user to SYSTEM through improper input validation in the GUI subsystem."
    },
    {
        "cve_id": "CVE-2023-36033",
        "title": "Windows DWM Core Library Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "19045", "22000", "22621", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5032189",
        "exploit_available": True,
        "description": "Zero-day in the Desktop Window Manager core library enabling authenticated attackers to gain SYSTEM privileges through memory corruption."
    },
    {
        "cve_id": "CVE-2024-21338",
        "title": "Windows Kernel Elevation of Privilege (appid.sys)",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22000", "22621", "22631", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5034763",
        "exploit_available": True,
        "description": "Vulnerability in the Windows kernel AppLocker driver (appid.sys) allowing local attackers to escalate from admin to kernel-level code execution, exploited by the Lazarus Group."
    },
    {
        "cve_id": "CVE-2025-24983",
        "title": "Win32k Use-After-Free Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "Use-after-free vulnerability in Win32k subsystem allows local privilege escalation to SYSTEM through crafted window message handling."
    },
    # -----------------------------------------------------------------------
    # Kernel -- afd.sys
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2023-21768",
        "title": "Windows Ancillary Function Driver (afd.sys) Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["22000", "22621"],
        "fixed_in_kb": "KB5022287",
        "exploit_available": True,
        "description": "Elevation of privilege in the Windows Ancillary Function Driver for WinSock (afd.sys) allows local attackers to gain SYSTEM privileges."
    },
    {
        "cve_id": "CVE-2024-38193",
        "title": "Windows Ancillary Function Driver (afd.sys) Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5041578",
        "exploit_available": True,
        "description": "Use-after-free vulnerability in afd.sys allowing local privilege escalation, exploited in the wild by the Lazarus Group to deploy rootkits."
    },
    # -----------------------------------------------------------------------
    # Kernel -- ntoskrnl / general
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-31956",
        "title": "Windows NTFS Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "18363", "17763", "14393"],
        "fixed_in_kb": "KB5003637",
        "exploit_available": True,
        "description": "Heap-based buffer overflow in the NTFS kernel driver allowing local privilege escalation, exploited in combination with CVE-2021-31955 by PuzzleMaker APT."
    },
    {
        "cve_id": "CVE-2021-36934",
        "title": "Windows Elevation of Privilege (HiveNightmare / SeriousSAM)",
        "severity": "Important",
        "affected_product": "Windows 10",
        "affected_builds": ["19041", "19042", "19043", "19044", "18363"],
        "fixed_in_kb": "KB5004237",
        "exploit_available": True,
        "description": "Overly permissive ACLs on SAM, SYSTEM, and SECURITY registry hive shadow copies allow non-admin users to read credential material and escalate privileges."
    },
    {
        "cve_id": "CVE-2024-26229",
        "title": "Windows CSC Service Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22000", "22621", "22631", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5037765",
        "exploit_available": True,
        "description": "Heap-based buffer overflow in the Windows Client-Side Caching (CSC) service driver csc.sys enabling local privilege escalation to SYSTEM."
    },
    {
        "cve_id": "CVE-2024-30088",
        "title": "Windows Kernel Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22000", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5039211",
        "exploit_available": True,
        "description": "Race condition in the Windows kernel allowing a local attacker to escalate privileges to SYSTEM through improper locking in I/O operations."
    },
    # -----------------------------------------------------------------------
    # LSASS
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-36955",
        "title": "Windows Common Log File System Driver Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "18363", "17763", "14393"],
        "fixed_in_kb": "KB5005565",
        "exploit_available": False,
        "description": "Vulnerability in the CLFS driver that could allow an authenticated attacker to run code with elevated privileges in the context of LSASS."
    },
    {
        "cve_id": "CVE-2022-26925",
        "title": "Windows LSA Spoofing Vulnerability",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5014692",
        "exploit_available": True,
        "description": "An unauthenticated attacker can coerce a domain controller to authenticate using NTLM, enabling relay to AD CS or other services for domain compromise."
    },
    # -----------------------------------------------------------------------
    # Active Directory / AD CS
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-42278",
        "title": "Active Directory Domain Services Elevation of Privilege (sAMAccountName Spoofing)",
        "severity": "Important",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5008602",
        "exploit_available": True,
        "description": "A domain user can manipulate the sAMAccountName attribute of a machine account to impersonate a domain controller, leading to domain admin compromise when chained with CVE-2021-42287."
    },
    {
        "cve_id": "CVE-2021-42287",
        "title": "Active Directory Domain Services Elevation of Privilege (noPac)",
        "severity": "Important",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5008602",
        "exploit_available": True,
        "description": "Kerberos PAC validation flaw allowing a domain user to impersonate a domain controller when combined with CVE-2021-42278 (collectively known as noPac / sAMAccountName impersonation)."
    },
    {
        "cve_id": "CVE-2022-26923",
        "title": "Active Directory Domain Services Elevation of Privilege (Certifried)",
        "severity": "Critical",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5014754",
        "exploit_available": True,
        "description": "An authenticated domain user can manipulate the dNSHostName attribute of a machine account to obtain a certificate for a different machine, enabling domain admin escalation through AD CS (Certifried attack)."
    },
    {
        "cve_id": "CVE-2022-34691",
        "title": "Active Directory Domain Services Elevation of Privilege",
        "severity": "Critical",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5015808",
        "exploit_available": False,
        "description": "AD CS certificate enrollment vulnerability allowing an authenticated attacker to manipulate subject names in certificates to escalate privileges within the domain."
    },
    {
        "cve_id": "CVE-2023-25746",
        "title": "Active Directory Certificate Services Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348", "25398"],
        "fixed_in_kb": "KB5023696",
        "exploit_available": False,
        "description": "Misconfigured certificate templates in AD CS allow authenticated attackers to request certificates impersonating high-privilege accounts."
    },
    # -----------------------------------------------------------------------
    # Kerberos
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2022-33679",
        "title": "Windows Kerberos Elevation of Privilege",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5017305",
        "exploit_available": False,
        "description": "Kerberos RC4-MD4 downgrade vulnerability allowing an unauthenticated attacker to perform credential theft through a man-in-the-middle position."
    },
    {
        "cve_id": "CVE-2022-37966",
        "title": "Windows Kerberos RC4-HMAC Elevation of Privilege",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "22000", "22621", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5019081",
        "exploit_available": True,
        "description": "Kerberos session key negotiation vulnerability allowing network attackers to forge service tickets and gain unauthorized access to Active Directory resources."
    },
    {
        "cve_id": "CVE-2022-37967",
        "title": "Windows Kerberos Elevation of Privilege (PAC Signature)",
        "severity": "Critical",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "20348"],
        "fixed_in_kb": "KB5020009",
        "exploit_available": False,
        "description": "Kerberos PAC signature validation bypass allowing an authenticated attacker to modify PAC data and escalate privileges within the domain."
    },
    # -----------------------------------------------------------------------
    # Token / Impersonation (Potato-family prerequisites)
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2020-1113",
        "title": "Windows Task Scheduler Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["18362", "18363", "17763", "14393"],
        "fixed_in_kb": "KB4556799",
        "exploit_available": True,
        "description": "Improper validation of authentication in the Task Scheduler allows local privilege escalation via token impersonation, a prerequisite for certain Potato exploits."
    },
    {
        "cve_id": "CVE-2023-21746",
        "title": "Windows NTLM Elevation of Privilege (LocalPotato)",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "19045", "22000", "22621", "17763", "14393", "20348", "25398"],
        "fixed_in_kb": "KB5022282",
        "exploit_available": True,
        "description": "Local NTLM authentication relay vulnerability (LocalPotato) allowing a local attacker to escalate from a service account to SYSTEM through NTLM type juggling on local authentication."
    },
    # -----------------------------------------------------------------------
    # RPC / DCOM / COM
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-26414",
        "title": "Windows DCOM Server Security Feature Bypass",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "18363", "17763", "14393"],
        "fixed_in_kb": "KB5003637",
        "exploit_available": False,
        "description": "Security feature bypass in the DCOM server hardening related to authentication level negotiation, impacting DCOM-based lateral movement and privilege escalation."
    },
    {
        "cve_id": "CVE-2021-43883",
        "title": "Windows Installer Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5008212",
        "exploit_available": True,
        "description": "Bypass of the CVE-2021-41379 patch in the Windows Installer service, allowing a standard user to escalate to SYSTEM by manipulating MSI installation behaviour."
    },
    {
        "cve_id": "CVE-2021-41379",
        "title": "Windows Installer Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "18363", "17763", "14393"],
        "fixed_in_kb": "KB5007186",
        "exploit_available": True,
        "description": "The Windows Installer service improperly handles junction points during package installation, allowing a standard user to overwrite arbitrary files and escalate to SYSTEM."
    },
    # -----------------------------------------------------------------------
    # UAC Bypass related
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2023-36874",
        "title": "Windows Error Reporting Service Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19044", "19045", "22000", "22621", "17763", "14393", "20348", "25398"],
        "fixed_in_kb": "KB5028166",
        "exploit_available": True,
        "description": "Vulnerability in the Windows Error Reporting (WER) service allowing an attacker with local access to escalate privileges, exploited in the wild as a UAC/integrity bypass."
    },
    # -----------------------------------------------------------------------
    # Remote Desktop / RDP
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2022-21893",
        "title": "Remote Desktop Protocol Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5009543",
        "exploit_available": False,
        "description": "Named pipe hijacking vulnerability in the RDP client allows an attacker connected to the same RDP host to intercept smart card credentials and escalate privileges."
    },
    # -----------------------------------------------------------------------
    # SMB
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2022-24500",
        "title": "Windows SMB Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19041", "19042", "19043", "19044", "22000", "17763", "14393", "20348"],
        "fixed_in_kb": "KB5012170",
        "exploit_available": False,
        "description": "Integer overflow in the Windows SMB client allows remote code execution when connecting to a malicious SMB server."
    },
    # -----------------------------------------------------------------------
    # Exchange / ProxyLogon / ProxyShell (server-side, included for completeness)
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2021-34473",
        "title": "Microsoft Exchange Server Remote Code Execution (ProxyShell)",
        "severity": "Critical",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393"],
        "fixed_in_kb": "KB5001779",
        "exploit_available": True,
        "description": "Pre-authentication remote code execution in Microsoft Exchange Server via ProxyShell exploit chain. When Exchange is on the DC, this provides direct SYSTEM on the domain controller."
    },
    # -----------------------------------------------------------------------
    # Netlogon / ZeroLogon
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2020-1472",
        "title": "Netlogon Elevation of Privilege (ZeroLogon)",
        "severity": "Critical",
        "affected_product": "Windows Server",
        "affected_builds": ["17763", "14393", "18363"],
        "fixed_in_kb": "KB4571694",
        "exploit_available": True,
        "description": "Critical flaw in the Netlogon Remote Protocol (MS-NRPC) cryptographic implementation allows an unauthenticated attacker to set a domain controller machine account password to an empty string, achieving full domain compromise."
    },
    # -----------------------------------------------------------------------
    # Additional kernel / driver CVEs (2024-2025)
    # -----------------------------------------------------------------------
    {
        "cve_id": "CVE-2024-21345",
        "title": "Windows Kernel Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["22621", "22631", "26100", "19044", "19045"],
        "fixed_in_kb": "KB5034763",
        "exploit_available": False,
        "description": "Use-after-free vulnerability in the Windows kernel allowing local authenticated attackers to escalate privileges through improper object lifetime management."
    },
    {
        "cve_id": "CVE-2024-30078",
        "title": "Windows WiFi Driver Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22000", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5039211",
        "exploit_available": False,
        "description": "Remote code execution vulnerability in the Windows WiFi driver allowing an unauthenticated attacker within WiFi range to execute arbitrary code on the target system."
    },
    {
        "cve_id": "CVE-2024-38106",
        "title": "Windows Kernel Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5041578",
        "exploit_available": True,
        "description": "Race condition in the Windows kernel allowing local privilege escalation to SYSTEM, actively exploited in the wild."
    },
    {
        "cve_id": "CVE-2024-38107",
        "title": "Windows Power Dependency Coordinator Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5041578",
        "exploit_available": True,
        "description": "Use-after-free in the Windows Power Dependency Coordinator allowing local privilege escalation, exploited in zero-day attacks."
    },
    {
        "cve_id": "CVE-2024-38213",
        "title": "Windows Mark of the Web Security Feature Bypass",
        "severity": "Moderate",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100"],
        "fixed_in_kb": "KB5041578",
        "exploit_available": True,
        "description": "Bypass of SmartScreen protections through copy-pasting files from WebDAV shares, allowing execution of untrusted content without Mark of the Web warnings."
    },
    {
        "cve_id": "CVE-2025-21418",
        "title": "Windows Ancillary Function Driver (afd.sys) Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5051974",
        "exploit_available": True,
        "description": "Heap-based buffer overflow in afd.sys enabling local privilege escalation to SYSTEM, exploited in the wild in targeted attacks."
    },
    {
        "cve_id": "CVE-2025-21391",
        "title": "Windows Storage Elevation of Privilege",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5051974",
        "exploit_available": True,
        "description": "Windows Storage link following vulnerability allowing authenticated attackers to delete arbitrary files with SYSTEM privileges, enabling further escalation."
    },
    {
        "cve_id": "CVE-2025-24984",
        "title": "Windows NTFS Information Disclosure",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "NTFS out-of-bounds read vulnerability allowing local attackers to read sensitive kernel memory contents through crafted USB devices."
    },
    {
        "cve_id": "CVE-2025-24985",
        "title": "Windows Fast FAT File System Driver Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "Integer overflow in the Windows Fast FAT file system driver allowing code execution through a specially crafted VHD image."
    },
    {
        "cve_id": "CVE-2025-24991",
        "title": "Windows NTFS Information Disclosure",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "NTFS out-of-bounds read vulnerability enabling local authenticated attackers to disclose sensitive information from kernel memory."
    },
    {
        "cve_id": "CVE-2025-24993",
        "title": "Windows NTFS Remote Code Execution",
        "severity": "Critical",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "Heap-based buffer overflow in the NTFS driver allowing code execution through mounting a specially crafted VHD image."
    },
    {
        "cve_id": "CVE-2025-26633",
        "title": "Microsoft Management Console Security Feature Bypass",
        "severity": "Important",
        "affected_product": "Windows",
        "affected_builds": ["19044", "19045", "22621", "22631", "26100", "17763", "20348", "25398"],
        "fixed_in_kb": "KB5053596",
        "exploit_available": True,
        "description": "Security feature bypass in MMC snap-ins enabling an attacker to bypass security restrictions and execute malicious code in the context of the user."
    },
]


# ---------------------------------------------------------------------------
# WESNGAnalyzer
# ---------------------------------------------------------------------------


class WESNGAnalyzer:
    """Analyses ``systeminfo`` output to identify missing patches and applicable CVEs.

    The analyser loads a CVE database (either from a user-specified path,
    the default ``~/.winxploit/data/wesng_db.json``, or the built-in
    database compiled into this module) and cross-references it against
    parsed systeminfo data to produce a list of potentially missing
    security patches.

    Args:
        cve_database_path: Path to a custom JSON CVE database file.
            If ``None``, the analyser looks for the default database at
            ``~/.winxploit/data/wesng_db.json`` and falls back to the
            built-in database.
    """

    def __init__(self, cve_database_path: str | None = None) -> None:
        self._cve_entries: list[CVEEntry] = []
        self._db_path: Path | None = None
        self._db_source: str = "builtin"

        if cve_database_path is not None:
            self._db_path = Path(cve_database_path)
            self._load_database_from_file(self._db_path)
        else:
            default_path = _DEFAULT_DB_DIR / _DEFAULT_DB_NAME
            if default_path.exists():
                self._db_path = default_path
                self._load_database_from_file(default_path)
            else:
                self._load_builtin_database()

        logger.info(
            "WESNGAnalyzer initialised with %d CVE entries (source: %s)",
            len(self._cve_entries),
            self._db_source,
        )

    # -- Public API ----------------------------------------------------------

    def analyze(self, systeminfo_output: str) -> WESNGResult:
        """Parse ``systeminfo`` output and identify missing patches.

        The analysis pipeline:

        1. Extract OS version, build number, and architecture from the
           raw ``systeminfo`` text.
        2. Extract the list of installed hotfix KB identifiers.
        3. Cross-reference each CVE in the database against the target's
           OS name, build number, and installed hotfixes.
        4. Compile the results into a :class:`WESNGResult` with counts of
           total missing, critical missing, and exploitable missing patches.

        Args:
            systeminfo_output: Raw text output of the Windows ``systeminfo``
                command.

        Returns:
            A :class:`WESNGResult` containing the parsed system info and
            a list of applicable missing patches, sorted by severity.
        """
        sysinfo = self.parse_systeminfo(systeminfo_output)
        missing = self._find_missing_patches(sysinfo)

        # Sort by severity (Critical first), then by exploit availability
        missing.sort(key=lambda c: (c.severity_rank, not c.exploit_available))

        critical_count = sum(
            1 for c in missing if c.severity == "Critical"
        )
        exploitable_count = sum(
            1 for c in missing if c.exploit_available
        )

        result = WESNGResult(
            system_info=sysinfo,
            missing_patches=missing,
            total_missing=len(missing),
            critical_missing=critical_count,
            exploitable_missing=exploitable_count,
        )

        logger.info(
            "Analysis complete for %s: %d missing patches "
            "(%d critical, %d exploitable)",
            sysinfo.hostname or "unknown",
            result.total_missing,
            result.critical_missing,
            result.exploitable_missing,
        )

        return result

    def parse_systeminfo(self, raw: str) -> SystemInfo:
        """Parse raw ``systeminfo`` command output into structured data.

        Extracts OS name, version, build number, architecture, hostname,
        domain, and installed hotfix KB identifiers from the text.

        Args:
            raw: The complete text output of ``systeminfo.exe``.

        Returns:
            A :class:`SystemInfo` instance with all extracted fields.
        """
        os_name = self._extract_field(_RE_OS_NAME, raw, "Unknown OS")
        os_version = self._extract_field(_RE_OS_VERSION, raw, "")
        self._extract_field(_RE_OS_BUILD, raw, "")
        system_type = self._extract_field(_RE_SYSTEM_TYPE, raw, "x64")
        hostname = self._extract_field(_RE_HOSTNAME, raw, "")
        domain = self._extract_field(_RE_DOMAIN, raw, "")

        # Extract the numeric build number from the version string
        os_build = self._extract_build_number(os_version)

        # Normalise architecture
        architecture = _ARCH_MAP.get(system_type.lower().strip(), system_type.strip())

        # Extract all KB identifiers from the hotfix section
        hotfixes = self._extract_hotfixes(raw)

        return SystemInfo(
            os_name=os_name.strip(),
            os_version=os_version.strip(),
            os_build=os_build,
            architecture=architecture,
            hotfixes=hotfixes,
            hostname=hostname.strip(),
            domain=domain.strip(),
        )

    async def update_database(self) -> bool:
        """Update the CVE database from the latest available data.

        This method ensures the database directory exists, writes the
        current built-in database to disk as the baseline, and logs the
        operation.  In a future release this will support fetching updated
        CVE data from a remote feed.

        Returns:
            ``True`` if the database was successfully written to disk,
            ``False`` on failure.
        """
        target_dir = _DEFAULT_DB_DIR
        target_path = target_dir / _DEFAULT_DB_NAME

        try:
            target_dir.mkdir(parents=True, exist_ok=True)

            db_content: dict[str, Any] = {
                "metadata": {
                    "version": "1.0.0",
                    "generated": datetime.now(UTC).isoformat(),
                    "entry_count": len(_BUILTIN_CVE_DATABASE),
                    "source": "winxploit-builtin",
                },
                "cves": _BUILTIN_CVE_DATABASE,
            }

            target_path.write_text(
                json.dumps(db_content, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

            logger.info(
                "CVE database written to %s (%d entries)",
                target_path,
                len(_BUILTIN_CVE_DATABASE),
            )

            # Reload the database from the file we just wrote
            self._load_database_from_file(target_path)
            return True

        except OSError as exc:
            logger.error("Failed to update CVE database: %s", exc)
            return False

    @property
    def cve_count(self) -> int:
        """Return the number of CVEs loaded in the database."""
        return len(self._cve_entries)

    @property
    def database_source(self) -> str:
        """Return a label indicating the database source."""
        return self._db_source

    def get_cve(self, cve_id: str) -> CVEEntry | None:
        """Look up a specific CVE by its identifier.

        Args:
            cve_id: The CVE identifier (e.g. ``"CVE-2021-34527"``).

        Returns:
            The :class:`CVEEntry` if found, otherwise ``None``.
        """
        normalised = cve_id.upper().strip()
        for entry in self._cve_entries:
            if entry.cve_id.upper() == normalised:
                return entry
        return None

    def get_cves_by_severity(self, severity: str) -> list[CVEEntry]:
        """Return all CVEs matching a given severity level.

        Args:
            severity: One of ``"Critical"``, ``"Important"``,
                ``"Moderate"``, or ``"Low"``.

        Returns:
            A list of matching :class:`CVEEntry` instances.
        """
        normalised = severity.strip().title()
        return [e for e in self._cve_entries if e.severity == normalised]

    def get_exploitable_cves(self) -> list[CVEEntry]:
        """Return all CVEs that have known public exploits."""
        return [e for e in self._cve_entries if e.exploit_available]

    # -- Private helpers -----------------------------------------------------

    def _load_database_from_file(self, path: Path) -> None:
        """Load CVE entries from a JSON database file.

        The expected format is::

            {
                "metadata": { ... },
                "cves": [ { "cve_id": "...", ... }, ... ]
            }

        Args:
            path: Filesystem path to the JSON database.

        Raises:
            FileNotFoundError: If the file does not exist.
            ValueError: If the JSON structure is invalid.
        """
        if not path.exists():
            raise FileNotFoundError(f"CVE database not found: {path}")

        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            logger.error("Invalid JSON in CVE database %s: %s", path, exc)
            logger.warning("Falling back to built-in database")
            self._load_builtin_database()
            return

        cve_list: list[dict[str, Any]] = []
        if isinstance(data, dict):
            cve_list = data.get("cves", [])
        elif isinstance(data, list):
            cve_list = data
        else:
            logger.error(
                "Unexpected CVE database format in %s, "
                "falling back to built-in",
                path,
            )
            self._load_builtin_database()
            return

        self._cve_entries = [CVEEntry.from_dict(entry) for entry in cve_list]
        self._db_source = f"file:{path}"
        logger.debug("Loaded %d CVEs from %s", len(self._cve_entries), path)

    def _load_builtin_database(self) -> None:
        """Load the compiled-in CVE database."""
        self._cve_entries = [
            CVEEntry.from_dict(entry) for entry in _BUILTIN_CVE_DATABASE
        ]
        self._db_source = "builtin"
        logger.debug(
            "Loaded %d CVEs from built-in database", len(self._cve_entries)
        )

    def _find_missing_patches(self, sysinfo: SystemInfo) -> list[CVEEntry]:
        """Cross-reference the CVE database against installed hotfixes.

        A CVE is considered *missing* (i.e. the system is potentially
        vulnerable) when:

        1. The target OS name matches the CVE's affected product pattern.
        2. The target build number falls within the CVE's affected builds.
        3. The fixing KB is **not** present in the installed hotfixes.

        Args:
            sysinfo: Parsed system information from the target.

        Returns:
            A list of :class:`CVEEntry` instances representing missing
            patches.
        """
        installed_kbs = {kb.upper() for kb in sysinfo.hotfixes}
        target_build = sysinfo.major_build()
        os_lower = sysinfo.os_name.lower()

        missing: list[CVEEntry] = []

        for cve in self._cve_entries:
            # Check product applicability
            if not self._product_matches(cve.affected_product, os_lower):
                continue

            # Check build applicability
            if not self._build_matches(cve.affected_builds, target_build):
                continue

            # Check whether the fix is installed
            fixing_kb = cve.fixed_in_kb.upper().strip()
            if fixing_kb and fixing_kb in installed_kbs:
                continue

            # Check whether any superseding KB is installed
            # (For simplicity we check the exact KB; a full implementation
            # would track KB supersedence chains.)
            missing.append(cve)

        return missing

    @staticmethod
    def _product_matches(affected_product: str, os_name_lower: str) -> bool:
        """Determine whether the CVE's affected product matches the target OS.

        Args:
            affected_product: Product string from the CVE entry
                (e.g. ``"Windows"``, ``"Windows Server"``,
                ``"Windows 10"``).
            os_name_lower: Lowercase OS name from ``systeminfo``.

        Returns:
            ``True`` if the product pattern matches the OS name.
        """
        product_lower = affected_product.lower().strip()

        # "Windows" matches everything
        if product_lower == "windows":
            return "windows" in os_name_lower

        # "Windows Server" matches only server editions
        if product_lower == "windows server":
            return "server" in os_name_lower

        # "Windows 10" matches only Windows 10
        if product_lower == "windows 10":
            return "windows 10" in os_name_lower

        # "Windows 11" matches only Windows 11
        if product_lower == "windows 11":
            return "windows 11" in os_name_lower

        # Generic substring match
        return product_lower in os_name_lower

    @staticmethod
    def _build_matches(
        affected_builds: list[str], target_build: int
    ) -> bool:
        """Check if the target build number is within the affected range.

        Supports exact build numbers, ranges (``"19041-19045"``), and
        prefix matches.

        Args:
            affected_builds: List of build number strings or ranges.
            target_build:    The target's numeric build number.

        Returns:
            ``True`` if the target build is affected, or if
            ``affected_builds`` is empty (meaning all builds are affected).
        """
        if not affected_builds:
            return True

        target_str = str(target_build)

        for build_spec in affected_builds:
            build_spec = build_spec.strip()

            # Range: "19041-19045"
            if "-" in build_spec:
                parts = build_spec.split("-", 1)
                try:
                    low = int(parts[0].strip())
                    high = int(parts[1].strip())
                    if low <= target_build <= high:
                        return True
                except ValueError:
                    continue
            else:
                # Exact match
                try:
                    if int(build_spec) == target_build:
                        return True
                except ValueError:
                    # Fallback: string prefix match
                    if target_str.startswith(build_spec):
                        return True

        return False

    @staticmethod
    def _extract_field(
        pattern: re.Pattern[str], text: str, default: str
    ) -> str:
        """Extract a single field from systeminfo output using a regex.

        Args:
            pattern: Compiled regex with one capture group.
            text:    The full systeminfo text.
            default: Value to return if the pattern does not match.

        Returns:
            The matched group or the default value.
        """
        match = pattern.search(text)
        if match:
            return match.group(1).strip()
        return default

    @staticmethod
    def _extract_build_number(version_string: str) -> str:
        """Extract a numeric build number from a version string.

        Handles formats like ``"10.0.19041 N/A Build 19041"``,
        ``"10.0.22621.1234"``, and plain ``"19041"``.

        Args:
            version_string: The ``OS Version`` field from ``systeminfo``.

        Returns:
            The extracted build number string, or the original string
            if no build number can be identified.
        """
        # Try to find "Build NNNNN" first
        build_match = re.search(r"Build\s+(\d+)", version_string, re.IGNORECASE)
        if build_match:
            return build_match.group(1)

        # Try dotted version: take the third component (10.0.XXXXX)
        dotted = _RE_BUILD_NUMBER.search(version_string)
        if dotted:
            parts = dotted.group(1).split(".")
            if len(parts) >= 3:
                return parts[2]

        # Fallback: find any 5-digit number
        five_digit = re.search(r"\b(\d{5})\b", version_string)
        if five_digit:
            return five_digit.group(1)

        return version_string.strip()

    @staticmethod
    def _extract_hotfixes(raw: str) -> list[str]:
        """Extract all KB identifiers from systeminfo output.

        Searches the entire text for KB patterns (``KBnnnnnnn``) and
        returns a deduplicated, sorted list.

        Args:
            raw: The complete ``systeminfo`` output text.

        Returns:
            A sorted list of unique KB identifiers.
        """
        # Find the hotfix section -- everything after "Hotfix(s):"
        hotfix_section_match = re.search(
            r"Hotfix\(s\):\s*(.*?)(?:\n\S|\Z)",
            raw,
            re.DOTALL | re.IGNORECASE,
        )
        search_text = hotfix_section_match.group(1) if hotfix_section_match else raw

        matches = _RE_HOTFIX.findall(search_text)
        # Normalise to uppercase and deduplicate
        unique_kbs: set[str] = set()
        for kb in matches:
            unique_kbs.add(kb.upper())

        return sorted(unique_kbs)

    def __repr__(self) -> str:
        return (
            f"<WESNGAnalyzer entries={len(self._cve_entries)} "
            f"source={self._db_source!r}>"
        )
