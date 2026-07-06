"""
winxploit.modules.escalation.service - Service-Based Privilege Escalation Modules
=================================================================================

Modules that exploit weak Windows service configurations to achieve
privilege escalation:

- **dacl_abuse**: Abuse weak service DACLs to reconfigure service binPath.
- **binary_replace**: Replace writable service binaries with payloads.
- **unquoted_path**: Exploit unquoted service paths via binary planting.
- **dll_hijack**: Hijack DLL search order for service binaries.
- **failure_abuse**: Abuse service failure recovery actions.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.service.binary_replace import ServiceBinaryReplace
from winxploit.modules.escalation.service.dacl_abuse import ServiceDACLAbuse
from winxploit.modules.escalation.service.dll_hijack import ServiceDLLHijack
from winxploit.modules.escalation.service.failure_abuse import ServiceFailureAbuse
from winxploit.modules.escalation.service.unquoted_path import UnquotedServicePath

__all__ = [
    "ServiceDACLAbuse",
    "ServiceBinaryReplace",
    "UnquotedServicePath",
    "ServiceDLLHijack",
    "ServiceFailureAbuse",
]
