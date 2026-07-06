"""
winxploit.opsec.profiles - OPSEC Profile Package
=================================================

Re-exports all public symbols from the profile sub-modules for
convenient top-level imports.

Usage::

    from winxploit.opsec.profiles import (
        OPSECProfile,
        ProfileManager,
        PROFILES,
        GHOST,
        PROFESSIONAL,
        AGGRESSIVE,
        CTF,
    )

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.opsec.profiles.base import (
    AGGRESSIVE,
    CTF,
    GHOST,
    PROFESSIONAL,
    PROFILES,
    OPSECProfile,
    ProfileManager,
)

__all__: list[str] = [
    "OPSECProfile",
    "ProfileManager",
    "PROFILES",
    "GHOST",
    "PROFESSIONAL",
    "AGGRESSIVE",
    "CTF",
]
