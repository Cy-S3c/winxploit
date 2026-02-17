"""
winxploit.modules.escalation.ppl - PPL (Protected Process Light) Modules
=========================================================================

Modules that bypass Protected Process Light (PPL) protection on Windows
to enable credential extraction from LSASS on hardened systems where
RunAsPPL is enabled.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.ppl.ppl_bypass import PPLBypassModule

__all__ = [
    "PPLBypassModule",
]
