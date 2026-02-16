"""
winxploit.modules.evasion - Evasion Modules
=============================================

Modules that bypass or disable security controls on Windows targets
including AMSI, ETW, CLM, Windows Defender, event logging, Sysmon,
AppLocker, and parent PID spoofing.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.evasion.amsi import AMSIBypassModule
from winxploit.modules.evasion.applocker import AppLockerBypassModule
from winxploit.modules.evasion.clm import CLMBypassModule
from winxploit.modules.evasion.defender import DefenderEvasionModule
from winxploit.modules.evasion.etw import ETWPatchModule
from winxploit.modules.evasion.logging_evasion import LoggingEvasionModule
from winxploit.modules.evasion.ppid_spoof import PPIDSpoofModule
from winxploit.modules.evasion.sysmon import SysmonEvasionModule

__all__ = [
    "AMSIBypassModule",
    "AppLockerBypassModule",
    "CLMBypassModule",
    "DefenderEvasionModule",
    "ETWPatchModule",
    "LoggingEvasionModule",
    "PPIDSpoofModule",
    "SysmonEvasionModule",
]
