"""
winxploit.modules.escalation.uac - UAC Bypass Modules
=======================================================

Modules that bypass Windows User Account Control (UAC) to achieve
high-integrity execution from a medium-integrity context.  Techniques
include auto-elevated binary abuse, protocol handler hijacking,
INF file execution, environment variable manipulation, and token
duplication.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.uac.cmstp import CMSTPBypass
from winxploit.modules.escalation.uac.computerdefaults import ComputerDefaultsBypass
from winxploit.modules.escalation.uac.disk_cleanup import DiskCleanupBypass
from winxploit.modules.escalation.uac.eventvwr import EventVwrBypass
from winxploit.modules.escalation.uac.fodhelper import FodhelperBypass
from winxploit.modules.escalation.uac.sdclt import SdcltBypass
from winxploit.modules.escalation.uac.token_duplication import TokenDuplicationBypass

__all__ = [
    "FodhelperBypass",
    "EventVwrBypass",
    "SdcltBypass",
    "CMSTPBypass",
    "ComputerDefaultsBypass",
    "DiskCleanupBypass",
    "TokenDuplicationBypass",
]
