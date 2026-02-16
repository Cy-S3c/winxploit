"""
winxploit.modules.escalation.token - Token Privilege Abuse Modules
===================================================================

Modules that abuse Windows token privileges (SeDebugPrivilege,
SeBackupPrivilege, SeRestorePrivilege, SeLoadDriverPrivilege,
SeTakeOwnershipPrivilege, SeManageVolumePrivilege) and token
impersonation techniques for privilege escalation.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.token.impersonation import TokenImpersonation
from winxploit.modules.escalation.token.sebackup import SeBackupAbuse
from winxploit.modules.escalation.token.sedebug import SeDebugAbuse
from winxploit.modules.escalation.token.seloaddriver import SeLoadDriverAbuse
from winxploit.modules.escalation.token.semanagevolume import SeManageVolumeAbuse
from winxploit.modules.escalation.token.serestore import SeRestoreAbuse
from winxploit.modules.escalation.token.setakeownership import SeTakeOwnershipAbuse

__all__ = [
    "SeDebugAbuse",
    "SeBackupAbuse",
    "SeRestoreAbuse",
    "SeLoadDriverAbuse",
    "SeTakeOwnershipAbuse",
    "SeManageVolumeAbuse",
    "TokenImpersonation",
]
