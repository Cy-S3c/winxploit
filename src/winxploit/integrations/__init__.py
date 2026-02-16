"""
winxploit.integrations - External Tool Integrations
=====================================================

Provides integration layers for external security tools and databases,
bridging their output into the Winxploit module ecosystem.

Exports
-------
:class:`WESNGAnalyzer`
    Analyses ``systeminfo`` output to identify missing patches and
    applicable CVEs.  Wraps Windows Exploit Suggester - Next Generation
    (WES-NG) logic with a built-in CVE database.

:class:`ExploitSuggester`
    Maps identified vulnerabilities, missing patches, token privileges,
    and service misconfigurations to ranked Winxploit escalation modules.

Data classes
~~~~~~~~~~~~
:class:`SystemInfo`, :class:`CVEEntry`, :class:`WESNGResult`
    Structured containers for parsed system information and CVE data.

:class:`ExploitSuggestion`
    A single ranked exploit recommendation with confidence scoring.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.integrations.exploit_suggester import ExploitSuggester, ExploitSuggestion
from winxploit.integrations.wesng import (
    CVEEntry,
    SystemInfo,
    WESNGAnalyzer,
    WESNGResult,
)

__all__: list[str] = [
    "CVEEntry",
    "ExploitSuggester",
    "ExploitSuggestion",
    "SystemInfo",
    "WESNGAnalyzer",
    "WESNGResult",
]
