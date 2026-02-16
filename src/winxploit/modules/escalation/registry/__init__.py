"""
winxploit.modules.escalation.registry - Registry-Based Privilege Escalation Modules
====================================================================================

Modules that exploit weak Windows registry configurations to achieve
privilege escalation:

- **always_install_elevated**: Exploit AlwaysInstallElevated policy for SYSTEM MSI execution.
- **image_path**: Modify service ImagePath registry values.
- **autorun**: Abuse Run/RunOnce autorun registry entries.
- **ifeo**: Inject IFEO Debugger values for accessibility binary hijacking.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.registry.always_install_elevated import AlwaysInstallElevated
from winxploit.modules.escalation.registry.autorun import AutorunAbuse
from winxploit.modules.escalation.registry.ifeo import IFEOInjection
from winxploit.modules.escalation.registry.image_path import ServiceImagePath

__all__ = [
    "AlwaysInstallElevated",
    "ServiceImagePath",
    "AutorunAbuse",
    "IFEOInjection",
]
