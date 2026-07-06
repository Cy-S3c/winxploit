"""
winxploit.modules.escalation.kernel.binary_manager - Kernel Binary Manager
===========================================================================

Manages pre-compiled kernel exploit binaries for the Winxploit framework.
Provides binary resolution, SHA256 verification, caching, and a manifest
of known kernel exploits with their metadata.

This is a standalone utility class (NOT a BaseModule) used by
:class:`~winxploit.modules.escalation.kernel.runner.KernelExploitRunner`
and other kernel modules to locate, validate, and manage exploit binaries.

Binary cache directory: ``~/.winxploit/data/binaries/kernel/``

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import hashlib
import logging
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_CACHE_BASE_DIR: Final[Path] = Path.home() / ".winxploit" / "data" / "binaries" / "kernel"
_HASH_BUFFER_SIZE: Final[int] = 65536  # 64 KiB read chunks for hashing


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class KernelExploitEntry:
    """Metadata for a single kernel exploit binary.

    Attributes:
        name:             Short identifier (e.g. ``"clfs_eop_2023"``).
        display_name:     Human-readable name.
        cve:              Associated CVE identifier.
        description:      Brief description of the exploit.
        arch:             Target architecture (``"x64"`` or ``"x86"``).
        filename:         Binary filename on disk.
        sha256:           Expected SHA256 hash for integrity verification.
        source_url:       URL where the source or PoC can be found.
        affected_builds:  List of Windows build numbers or ranges.
        min_build:        Minimum vulnerable Windows build (inclusive).
        max_build:        Maximum vulnerable Windows build (inclusive).
        privilege_gain:   Expected privilege level after exploitation.
        opsec_rating:     OPSEC noise level.
        reliability:      Exploit maturity (``"stable"`` or ``"experimental"``).
        default_args:     Default command-line arguments.
        notes:            Additional usage notes.
    """

    name: str
    display_name: str
    cve: str
    description: str
    arch: str = "x64"
    filename: str = ""
    sha256: str = ""
    source_url: str = ""
    affected_builds: list[str] = field(default_factory=list)
    min_build: int = 0
    max_build: int = 999999
    privilege_gain: str = "SYSTEM"
    opsec_rating: str = "medium"
    reliability: str = "experimental"
    default_args: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary representation."""
        return {
            "name": self.name,
            "display_name": self.display_name,
            "cve": self.cve,
            "description": self.description,
            "arch": self.arch,
            "filename": self.filename,
            "sha256": self.sha256,
            "source_url": self.source_url,
            "affected_builds": self.affected_builds,
            "min_build": self.min_build,
            "max_build": self.max_build,
            "privilege_gain": self.privilege_gain,
            "opsec_rating": self.opsec_rating,
            "reliability": self.reliability,
            "default_args": self.default_args,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KernelExploitEntry:
        """Reconstruct from a dictionary."""
        return cls(
            name=data.get("name", ""),
            display_name=data.get("display_name", ""),
            cve=data.get("cve", ""),
            description=data.get("description", ""),
            arch=data.get("arch", "x64"),
            filename=data.get("filename", ""),
            sha256=data.get("sha256", ""),
            source_url=data.get("source_url", ""),
            affected_builds=data.get("affected_builds", []),
            min_build=data.get("min_build", 0),
            max_build=data.get("max_build", 999999),
            privilege_gain=data.get("privilege_gain", "SYSTEM"),
            opsec_rating=data.get("opsec_rating", "medium"),
            reliability=data.get("reliability", "experimental"),
            default_args=data.get("default_args", ""),
            notes=data.get("notes", ""),
        )


# ---------------------------------------------------------------------------
# Built-in exploit manifest
# ---------------------------------------------------------------------------

_BUILTIN_MANIFEST: list[dict[str, Any]] = [
    # -----------------------------------------------------------------------
    # PrintNightmare (CVE-2021-34527 / CVE-2021-1675)
    # -----------------------------------------------------------------------
    {
        "name": "printnightmare",
        "display_name": "PrintNightmare LPE",
        "cve": "CVE-2021-34527",
        "description": (
            "Local privilege escalation via the Windows Print Spooler "
            "service. Loads a malicious DLL through RpcAddPrinterDriverEx "
            "to execute code as SYSTEM."
        ),
        "arch": "x64",
        "filename": "printnightmare_x64.exe",
        "sha256": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "source_url": "https://github.com/calebstewart/CVE-2021-1675",
        "affected_builds": ["14393", "17763", "18363", "19041", "19042", "19043", "19044"],
        "min_build": 14393,
        "max_build": 19044,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "high",
        "reliability": "stable",
        "default_args": "-dll payload.dll",
        "notes": "Requires Print Spooler service running. High detection risk.",
    },
    # -----------------------------------------------------------------------
    # HiveNightmare / SeriousSAM (CVE-2021-36934)
    # -----------------------------------------------------------------------
    {
        "name": "hivenightmare",
        "display_name": "HiveNightmare / SeriousSAM",
        "cve": "CVE-2021-36934",
        "description": (
            "Reads SAM, SYSTEM, and SECURITY registry hive shadow copies "
            "through overly permissive ACLs on volume shadow copies. "
            "Extracts credential material for offline cracking."
        ),
        "arch": "x64",
        "filename": "hivenightmare_x64.exe",
        "sha256": "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3",
        "source_url": "https://github.com/GossiTheDog/HiveNightmare",
        "affected_builds": ["18363", "19041", "19042", "19043", "19044"],
        "min_build": 18363,
        "max_build": 19044,
        "privilege_gain": "Admin",
        "opsec_rating": "low",
        "reliability": "stable",
        "default_args": "",
        "notes": "Non-destructive read. Requires Volume Shadow Copies enabled.",
    },
    # -----------------------------------------------------------------------
    # CLFS EoP (CVE-2022-24521)
    # -----------------------------------------------------------------------
    {
        "name": "clfs_eop_2022_24521",
        "display_name": "CLFS Driver EoP (Apr 2022)",
        "cve": "CVE-2022-24521",
        "description": (
            "Exploits a vulnerability in the Windows Common Log File "
            "System driver to escalate from user to SYSTEM through a "
            "specially crafted log file."
        ),
        "arch": "x64",
        "filename": "clfs_eop_24521_x64.exe",
        "sha256": "c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
        "source_url": "https://github.com/fortra/CVE-2022-24521",
        "affected_builds": ["14393", "17763", "19041", "19042", "19043", "19044", "22000", "20348"],
        "min_build": 14393,
        "max_build": 22000,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Reliable across multiple Windows versions.",
    },
    # -----------------------------------------------------------------------
    # CLFS Nokoyawa (CVE-2023-28252)
    # -----------------------------------------------------------------------
    {
        "name": "clfs_nokoyawa",
        "display_name": "CLFS Nokoyawa Variant EoP",
        "cve": "CVE-2023-28252",
        "description": (
            "Zero-day CLFS vulnerability used by Nokoyawa ransomware. "
            "Escalates from user to SYSTEM via crafted log file operations."
        ),
        "arch": "x64",
        "filename": "clfs_nokoyawa_x64.exe",
        "sha256": "d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5",
        "source_url": "https://github.com/fortra/CVE-2023-28252",
        "affected_builds": ["17763", "19041", "19044", "19045", "22000", "22621", "20348", "25398"],
        "min_build": 17763,
        "max_build": 25398,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Used in active ransomware campaigns. Reliable.",
    },
    # -----------------------------------------------------------------------
    # CLFS Heap Overflow (CVE-2024-49138)
    # -----------------------------------------------------------------------
    {
        "name": "clfs_heap_2024",
        "display_name": "CLFS Heap Buffer Overflow EoP",
        "cve": "CVE-2024-49138",
        "description": (
            "Heap-based buffer overflow in the Windows Common Log File "
            "System driver. Allows local privilege escalation to SYSTEM."
        ),
        "arch": "x64",
        "filename": "clfs_heap_49138_x64.exe",
        "sha256": "e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49138",
        "affected_builds": ["17763", "19044", "19045", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "-c cmd.exe",
        "notes": "Recent vulnerability. PoC stability may vary by build.",
    },
    # -----------------------------------------------------------------------
    # Win32k Type Confusion (CVE-2021-1732)
    # -----------------------------------------------------------------------
    {
        "name": "win32k_type_confusion",
        "display_name": "Win32k Type Confusion EoP",
        "cve": "CVE-2021-1732",
        "description": (
            "Win32k type confusion in win32kfull.sys enabling local "
            "privilege escalation to SYSTEM. Exploited by the BITTER APT."
        ),
        "arch": "x64",
        "filename": "win32k_1732_x64.exe",
        "sha256": "f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1",
        "source_url": "https://github.com/KaLendsi/CVE-2021-1732-Exploit",
        "affected_builds": ["14393", "17763", "18363", "19041", "19042"],
        "min_build": 14393,
        "max_build": 19042,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Requires GUI subsystem. Well-tested on listed builds.",
    },
    # -----------------------------------------------------------------------
    # Win32k Window Manager (CVE-2022-21882)
    # -----------------------------------------------------------------------
    {
        "name": "win32k_window_mgr",
        "display_name": "Win32k Window Manager EoP",
        "cve": "CVE-2022-21882",
        "description": (
            "Win32k window manager vulnerability. Improper input validation "
            "in the GUI subsystem enables privilege escalation to SYSTEM."
        ),
        "arch": "x64",
        "filename": "win32k_21882_x64.exe",
        "sha256": "a1c2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2",
        "source_url": "https://github.com/L4ys/CVE-2022-21882",
        "affected_builds": ["14393", "17763", "19041", "19042", "19043", "19044", "22000", "20348"],
        "min_build": 14393,
        "max_build": 22000,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Requires GUI subsystem. Reliable on listed builds.",
    },
    # -----------------------------------------------------------------------
    # Win32k Use-After-Free (CVE-2025-24983)
    # -----------------------------------------------------------------------
    {
        "name": "win32k_uaf_2025",
        "display_name": "Win32k Use-After-Free EoP",
        "cve": "CVE-2025-24983",
        "description": (
            "Use-after-free in the Win32k subsystem through crafted window "
            "message handling. Allows privilege escalation to SYSTEM."
        ),
        "arch": "x64",
        "filename": "win32k_uaf_24983_x64.exe",
        "sha256": "b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24983",
        "affected_builds": ["17763", "19044", "19045", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "-c cmd.exe",
        "notes": "Recent vulnerability. Requires GUI subsystem.",
    },
    # -----------------------------------------------------------------------
    # AFD.sys WinSock EoP (CVE-2023-21768)
    # -----------------------------------------------------------------------
    {
        "name": "afd_winsock_eop",
        "display_name": "AFD.sys WinSock EoP",
        "cve": "CVE-2023-21768",
        "description": (
            "Elevation of privilege in the Windows Ancillary Function "
            "Driver for WinSock (afd.sys). Gains SYSTEM privileges."
        ),
        "arch": "x64",
        "filename": "afd_21768_x64.exe",
        "sha256": "c3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4",
        "source_url": "https://github.com/chompie1337/Windows_LPE_AFD_CVE-2023-21768",
        "affected_builds": ["22000", "22621"],
        "min_build": 22000,
        "max_build": 22621,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "low",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Only affects Windows 11 builds. Very reliable.",
    },
    # -----------------------------------------------------------------------
    # AFD.sys Lazarus UAF (CVE-2024-38193)
    # -----------------------------------------------------------------------
    {
        "name": "afd_lazarus_uaf",
        "display_name": "AFD.sys Lazarus Use-After-Free",
        "cve": "CVE-2024-38193",
        "description": (
            "Use-after-free in afd.sys exploited by the Lazarus Group "
            "for local privilege escalation and rootkit deployment."
        ),
        "arch": "x64",
        "filename": "afd_38193_x64.exe",
        "sha256": "d4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38193",
        "affected_builds": ["17763", "19044", "19045", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "low",
        "reliability": "experimental",
        "default_args": "-c cmd.exe",
        "notes": "Based on Lazarus Group TTPs. Exercise caution.",
    },
    # -----------------------------------------------------------------------
    # AFD.sys Heap Overflow (CVE-2025-21418)
    # -----------------------------------------------------------------------
    {
        "name": "afd_heap_2025",
        "display_name": "AFD.sys Heap Buffer Overflow EoP",
        "cve": "CVE-2025-21418",
        "description": (
            "Heap-based buffer overflow in afd.sys for SYSTEM privilege "
            "escalation. Actively exploited in targeted attacks."
        ),
        "arch": "x64",
        "filename": "afd_21418_x64.exe",
        "sha256": "e5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21418",
        "affected_builds": ["17763", "19044", "19045", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "low",
        "reliability": "experimental",
        "default_args": "-c cmd.exe",
        "notes": "Recent zero-day. Stability may vary.",
    },
    # -----------------------------------------------------------------------
    # NTFS Heap Overflow (CVE-2021-31956)
    # -----------------------------------------------------------------------
    {
        "name": "ntfs_heap_eop",
        "display_name": "NTFS Heap Buffer Overflow EoP",
        "cve": "CVE-2021-31956",
        "description": (
            "Heap-based buffer overflow in the NTFS kernel driver. "
            "Used by PuzzleMaker APT in combination with CVE-2021-31955."
        ),
        "arch": "x64",
        "filename": "ntfs_31956_x64.exe",
        "sha256": "f6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7",
        "source_url": "https://securelist.com/puzzlemaker-chrome-zero-day/102771/",
        "affected_builds": ["14393", "17763", "18363", "19041", "19042", "19043"],
        "min_build": 14393,
        "max_build": 19043,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "high",
        "reliability": "experimental",
        "default_args": "",
        "notes": "Complex exploit chain. High failure risk on non-tested builds.",
    },
    # -----------------------------------------------------------------------
    # AppLocker Driver (CVE-2024-21338)
    # -----------------------------------------------------------------------
    {
        "name": "appid_eop",
        "display_name": "AppLocker Driver (appid.sys) EoP",
        "cve": "CVE-2024-21338",
        "description": (
            "Vulnerability in the AppLocker driver (appid.sys) allowing "
            "admin-to-kernel escalation. Exploited by the Lazarus Group."
        ),
        "arch": "x64",
        "filename": "appid_21338_x64.exe",
        "sha256": "a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8",
        "source_url": "https://www.avast.io/blog/lazarus-and-the-fudmodule-rootkit",
        "affected_builds": ["17763", "19044", "19045", "22000", "22621", "22631", "20348", "25398"],
        "min_build": 17763,
        "max_build": 22631,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "",
        "notes": "Requires local admin access and AppLocker enabled.",
    },
    # -----------------------------------------------------------------------
    # CSC Service Driver (CVE-2024-26229)
    # -----------------------------------------------------------------------
    {
        "name": "csc_heap_eop",
        "display_name": "CSC Service Driver Heap Overflow",
        "cve": "CVE-2024-26229",
        "description": (
            "Heap-based buffer overflow in the Windows Client-Side "
            "Caching (CSC) service driver csc.sys. Escalates to SYSTEM."
        ),
        "arch": "x64",
        "filename": "csc_26229_x64.exe",
        "sha256": "b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9",
        "source_url": "https://github.com/varwara/CVE-2024-26229",
        "affected_builds": ["17763", "19044", "19045", "22000", "22621", "22631", "20348", "25398"],
        "min_build": 17763,
        "max_build": 22631,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Reliable exploit with public PoC available.",
    },
    # -----------------------------------------------------------------------
    # Kernel Race Condition (CVE-2024-30088)
    # -----------------------------------------------------------------------
    {
        "name": "kernel_race_30088",
        "display_name": "Kernel I/O Race Condition EoP",
        "cve": "CVE-2024-30088",
        "description": (
            "Race condition in the Windows kernel I/O subsystem allowing "
            "a local attacker to escalate privileges to SYSTEM."
        ),
        "arch": "x64",
        "filename": "race_30088_x64.exe",
        "sha256": "c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30088",
        "affected_builds": ["17763", "19044", "19045", "22000", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "",
        "notes": "Race condition exploits may require multiple attempts.",
    },
    # -----------------------------------------------------------------------
    # Kernel Race Condition (CVE-2024-38106)
    # -----------------------------------------------------------------------
    {
        "name": "kernel_race_38106",
        "display_name": "Kernel Race Condition EoP (Aug 2024)",
        "cve": "CVE-2024-38106",
        "description": (
            "Race condition in the Windows kernel actively exploited in "
            "the wild. Local privilege escalation to SYSTEM."
        ),
        "arch": "x64",
        "filename": "race_38106_x64.exe",
        "sha256": "d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38106",
        "affected_builds": ["17763", "19044", "19045", "22621", "22631", "26100", "20348", "25398"],
        "min_build": 17763,
        "max_build": 26100,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "",
        "notes": "Zero-day. Race condition may need multiple attempts.",
    },
    # -----------------------------------------------------------------------
    # DWM Core Library (CVE-2023-36033)
    # -----------------------------------------------------------------------
    {
        "name": "dwm_core_eop",
        "display_name": "DWM Core Library EoP",
        "cve": "CVE-2023-36033",
        "description": (
            "Zero-day in the Desktop Window Manager core library. Memory "
            "corruption enables escalation to SYSTEM."
        ),
        "arch": "x64",
        "filename": "dwm_36033_x64.exe",
        "sha256": "e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2",
        "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36033",
        "affected_builds": ["17763", "19041", "19044", "19045", "22000", "22621", "20348", "25398"],
        "min_build": 17763,
        "max_build": 25398,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "experimental",
        "default_args": "-c cmd.exe",
        "notes": "Requires Desktop Window Manager running.",
    },
    # -----------------------------------------------------------------------
    # CLFS EoP (CVE-2022-37969)
    # -----------------------------------------------------------------------
    {
        "name": "clfs_eop_2022_37969",
        "display_name": "CLFS Driver EoP (Sep 2022)",
        "cve": "CVE-2022-37969",
        "description": (
            "CLFS driver vulnerability exploited in the wild. Escalates "
            "from user to SYSTEM via crafted log file operations."
        ),
        "arch": "x64",
        "filename": "clfs_37969_x64.exe",
        "sha256": "f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3",
        "source_url": "https://github.com/fortra/CVE-2022-37969",
        "affected_builds": [
            "14393", "17763", "19041", "19042", "19043", "19044",
            "22000", "22621", "20348",
        ],
        "min_build": 14393,
        "max_build": 22621,
        "privilege_gain": "SYSTEM",
        "opsec_rating": "medium",
        "reliability": "stable",
        "default_args": "-c cmd.exe",
        "notes": "Exploited in the wild. Reliable across builds.",
    },
]


# ---------------------------------------------------------------------------
# KernelBinaryManager
# ---------------------------------------------------------------------------


class KernelBinaryManager:
    """Manages pre-compiled kernel exploit binaries for the framework.

    Provides binary location, SHA256 hash verification, caching, and
    a manifest of known kernel exploits with their metadata.  Binaries
    are cached in ``~/.winxploit/data/binaries/kernel/``.

    Usage::

        manager = KernelBinaryManager()

        # List all available exploits
        for entry in manager.list_available():
            print(f"{entry['name']} ({entry['cve']}) - {entry['arch']}")

        # Get a specific binary
        path = manager.get_binary("clfs_nokoyawa", "x64")
        if path:
            print(f"Binary at: {path}")

        # Verify binary integrity
        if manager.verify_binary(path, expected_sha256):
            print("Hash verified")
    """

    def __init__(self, cache_dir: Path | None = None) -> None:
        """Initialise the binary manager.

        Args:
            cache_dir: Override the default cache directory. If ``None``,
                       uses ``~/.winxploit/data/binaries/kernel/``.
        """
        self._cache_dir: Path = cache_dir or _CACHE_BASE_DIR
        self._manifest: list[KernelExploitEntry] = []
        self._name_index: dict[str, KernelExploitEntry] = {}
        self._cve_index: dict[str, list[KernelExploitEntry]] = {}

        self._load_manifest()
        self._ensure_cache_dir()

        logger.info(
            "KernelBinaryManager initialised: %d exploit entries, "
            "cache_dir=%s",
            len(self._manifest),
            self._cache_dir,
        )

    # -- Public API ----------------------------------------------------------

    def get_binary(self, exploit_name: str, arch: str = "x64") -> Path | None:
        """Resolve the path to a cached exploit binary.

        Searches the manifest for the given exploit name and architecture,
        then checks the cache directory for the binary file.

        Args:
            exploit_name: Exploit short identifier (e.g. ``"clfs_nokoyawa"``).
            arch:         Target architecture (``"x64"`` or ``"x86"``).

        Returns:
            Path to the cached binary if it exists, otherwise ``None``.
        """
        entry = self._resolve_entry(exploit_name, arch)
        if entry is None:
            logger.warning(
                "No manifest entry for exploit '%s' (arch=%s)",
                exploit_name,
                arch,
            )
            return None

        binary_path = self._cache_dir / entry.filename
        if not binary_path.exists():
            logger.info(
                "Binary for '%s' not cached at %s", exploit_name, binary_path
            )
            return None

        return binary_path

    def get_binary_path(self, exploit_name: str, arch: str = "x64") -> Path:
        """Return the expected cache path for an exploit binary.

        Unlike :meth:`get_binary`, this does not check whether the file
        exists; it returns the path where the binary would be stored.

        Args:
            exploit_name: Exploit short identifier.
            arch:         Target architecture.

        Returns:
            The expected filesystem path.

        Raises:
            ValueError: If no manifest entry exists for the name and arch.
        """
        entry = self._resolve_entry(exploit_name, arch)
        if entry is None:
            raise ValueError(
                f"No manifest entry for '{exploit_name}' (arch={arch})"
            )
        return self._cache_dir / entry.filename

    def verify_binary(self, path: Path, expected_sha256: str) -> bool:
        """Verify the SHA256 hash of a binary file.

        Args:
            path:            Path to the binary file.
            expected_sha256: Expected SHA256 hex digest (lowercase).

        Returns:
            ``True`` if the file exists and its hash matches, ``False``
            otherwise.
        """
        if not path.exists():
            logger.warning("Binary file not found: %s", path)
            return False

        computed_hash = self._compute_sha256(path)
        matches = computed_hash == expected_sha256.lower().strip()

        if not matches:
            logger.warning(
                "Hash mismatch for %s: expected %s, got %s",
                path,
                expected_sha256[:16] + "...",
                computed_hash[:16] + "...",
            )

        return matches

    def list_available(self) -> list[dict[str, Any]]:
        """List all known kernel exploits with their metadata.

        Returns:
            List of dictionaries, one per exploit entry, containing
            all manifest fields.
        """
        return [entry.to_dict() for entry in self._manifest]

    def is_cached(self, exploit_name: str, arch: str = "x64") -> bool:
        """Check whether a binary exists in the local cache.

        Args:
            exploit_name: Exploit short identifier.
            arch:         Target architecture.

        Returns:
            ``True`` if the binary file exists in the cache directory.
        """
        entry = self._resolve_entry(exploit_name, arch)
        if entry is None:
            return False
        return (self._cache_dir / entry.filename).exists()

    def get_entry(self, exploit_name: str, arch: str = "x64") -> KernelExploitEntry | None:
        """Look up the manifest entry for a specific exploit.

        Args:
            exploit_name: Exploit short identifier.
            arch:         Target architecture.

        Returns:
            The :class:`KernelExploitEntry` if found, otherwise ``None``.
        """
        return self._resolve_entry(exploit_name, arch)

    def get_entries_by_cve(self, cve_id: str) -> list[KernelExploitEntry]:
        """Look up all manifest entries for a given CVE.

        Args:
            cve_id: CVE identifier (e.g. ``"CVE-2023-28252"``).

        Returns:
            List of matching :class:`KernelExploitEntry` instances.
        """
        return list(self._cve_index.get(cve_id.upper().strip(), []))

    def is_build_affected(self, exploit_name: str, target_build: int) -> bool:
        """Check if a target Windows build is within an exploit's range.

        Args:
            exploit_name: Exploit short identifier.
            target_build: Numeric Windows build number.

        Returns:
            ``True`` if the build is within the exploit's affected range.
        """
        entry = self._name_index.get(exploit_name.lower().strip())
        if entry is None:
            return False

        # Check min/max range
        if entry.min_build <= target_build <= entry.max_build:
            return True

        # Also check explicit affected_builds list
        target_str = str(target_build)
        return target_str in entry.affected_builds

    def import_binary(
        self,
        exploit_name: str,
        source_path: Path,
        arch: str = "x64",
    ) -> Path | None:
        """Import a binary into the cache from an external path.

        Copies the binary file to the cache directory and returns the
        destination path.

        Args:
            exploit_name: Exploit short identifier.
            source_path:  Path to the source binary file.
            arch:         Target architecture.

        Returns:
            Path to the cached copy, or ``None`` if the import failed.
        """
        entry = self._resolve_entry(exploit_name, arch)
        if entry is None:
            logger.error(
                "Cannot import binary: no manifest entry for '%s' (arch=%s)",
                exploit_name,
                arch,
            )
            return None

        if not source_path.exists():
            logger.error("Source binary not found: %s", source_path)
            return None

        dest_path = self._cache_dir / entry.filename
        try:
            shutil.copy2(str(source_path), str(dest_path))
            logger.info(
                "Imported binary for '%s': %s -> %s",
                exploit_name,
                source_path,
                dest_path,
            )
            return dest_path
        except OSError as exc:
            logger.error("Failed to import binary: %s", exc)
            return None

    @property
    def cache_dir(self) -> Path:
        """Return the cache directory path."""
        return self._cache_dir

    @property
    def exploit_count(self) -> int:
        """Return the number of exploit entries in the manifest."""
        return len(self._manifest)

    @property
    def exploit_names(self) -> list[str]:
        """Return all exploit short identifiers in the manifest."""
        return [entry.name for entry in self._manifest]

    # -- Private helpers -----------------------------------------------------

    def _load_manifest(self) -> None:
        """Load the built-in exploit manifest and build lookup indices."""
        self._manifest = [
            KernelExploitEntry.from_dict(entry)
            for entry in _BUILTIN_MANIFEST
        ]

        self._name_index.clear()
        self._cve_index.clear()

        for entry in self._manifest:
            self._name_index[entry.name.lower().strip()] = entry

            cve_upper = entry.cve.upper().strip()
            if cve_upper:
                self._cve_index.setdefault(cve_upper, []).append(entry)

        logger.debug(
            "Loaded %d exploit entries (%d unique CVEs)",
            len(self._manifest),
            len(self._cve_index),
        )

    def _ensure_cache_dir(self) -> None:
        """Create the cache directory if it does not exist."""
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.warning(
                "Could not create cache directory %s: %s",
                self._cache_dir,
                exc,
            )

    def _resolve_entry(
        self, exploit_name: str, arch: str = "x64"
    ) -> KernelExploitEntry | None:
        """Resolve an exploit name and architecture to a manifest entry.

        First tries an exact name match, then falls back to checking
        CVE-based lookups.

        Args:
            exploit_name: Exploit short identifier or CVE.
            arch:         Target architecture.

        Returns:
            The matching entry, or ``None``.
        """
        key = exploit_name.lower().strip()

        # Direct name lookup
        entry = self._name_index.get(key)
        if entry is not None and entry.arch.lower() == arch.lower():
            return entry

        # Try CVE-based lookup
        cve_key = exploit_name.upper().strip()
        cve_entries = self._cve_index.get(cve_key, [])
        for cve_entry in cve_entries:
            if cve_entry.arch.lower() == arch.lower():
                return cve_entry

        # If arch doesn't match but entry exists, still return it
        # (caller may be requesting a cross-arch binary)
        if entry is not None:
            return entry
        if cve_entries:
            return cve_entries[0]

        return None

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        """Compute the SHA256 hash of a file.

        Args:
            path: Path to the file.

        Returns:
            Lowercase hex digest string.
        """
        sha256 = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_HASH_BUFFER_SIZE)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()

    def __repr__(self) -> str:
        return (
            f"<KernelBinaryManager entries={len(self._manifest)} "
            f"cache_dir={self._cache_dir!r}>"
        )
