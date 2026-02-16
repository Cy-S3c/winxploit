"""
winxploit.modules.credential.hive - Registry Hive Credential Extraction
=========================================================================

Modules for extracting credentials from Windows registry hive files
and DPAPI-protected data stores.

Modules
-------

  - :class:`SAMDumpModule` -- Dump SAM/SYSTEM hives and extract local
    NTLM password hashes (T1003.002).

  - :class:`DPAPIModule` -- DPAPI master key extraction and Credential
    Manager blob decryption (T1555.004, T1003.004).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.credential.hive.dpapi import DPAPIModule
from winxploit.modules.credential.hive.sam_dump import SAMDumpModule

__all__ = [
    "SAMDumpModule",
    "DPAPIModule",
]
