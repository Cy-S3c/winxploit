"""
winxploit.modules.escalation.kernel - Kernel Privilege Escalation Modules
==========================================================================

Provides modules and utilities for Windows kernel-level privilege
escalation including vulnerability analysis, binary management, generic
exploit execution, and the Bring Your Own Vulnerable Driver (BYOVD)
technique.

Modules:
    KernelExploitSuggester  Analyse missing patches and suggest kernel exploits.
    KernelExploitRunner     Upload and execute kernel exploit binaries.
    BYOVDExploit            Load a vulnerable driver for kernel exploitation.

Utilities:
    KernelBinaryManager     Manage pre-compiled kernel exploit binaries.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.kernel.binary_manager import (
    KernelBinaryManager,
    KernelExploitEntry,
)
from winxploit.modules.escalation.kernel.byovd import BYOVDExploit
from winxploit.modules.escalation.kernel.exploit_suggester import (
    KernelExploitSuggester,
)
from winxploit.modules.escalation.kernel.runner import KernelExploitRunner

__all__: list[str] = [
    "BYOVDExploit",
    "KernelBinaryManager",
    "KernelExploitEntry",
    "KernelExploitRunner",
    "KernelExploitSuggester",
]
