"""
winxploit.modules.credential.lsass - LSASS Credential Extraction Modules
==========================================================================

This sub-package contains modules for extracting credentials from the
Windows Local Security Authority Subsystem Service (LSASS) process
memory and related credential stores.

Modules:
    SecretsDumpModule   -- Remote SAM/LSA/NTDS extraction via Impacket
    MimikatzModule      -- Mimikatz binary upload, execute, and parse
    ComsvcsDumpModule   -- LOLBin LSASS dump via comsvcs.dll MiniDump
    NanodumpModule      -- Stealthy dump via direct syscalls (Nanodump)
    PypykatzModule      -- Pure-Python offline minidump parser

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.credential.lsass.comsvcs import ComsvcsDumpModule
from winxploit.modules.credential.lsass.mimikatz import MimikatzModule
from winxploit.modules.credential.lsass.nanodump import NanodumpModule
from winxploit.modules.credential.lsass.pypykatz_module import PypykatzModule
from winxploit.modules.credential.lsass.secretsdump import SecretsDumpModule

__all__ = [
    "ComsvcsDumpModule",
    "MimikatzModule",
    "NanodumpModule",
    "PypykatzModule",
    "SecretsDumpModule",
]
