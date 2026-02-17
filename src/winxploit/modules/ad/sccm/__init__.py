"""
winxploit.modules.ad.sccm - SCCM/MECM Attack Modules
======================================================

Modules for enumerating and attacking Microsoft System Center
Configuration Manager (SCCM) / Microsoft Endpoint Configuration
Manager (MECM) infrastructure.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.ad.sccm.admin_abuse import SCCMAdminAbuse
from winxploit.modules.ad.sccm.client_push import SCCMClientPushAbuse
from winxploit.modules.ad.sccm.credential_extraction import SCCMCredentialExtraction
from winxploit.modules.ad.sccm.enumerator import SCCMEnumerator
from winxploit.modules.ad.sccm.site_takeover import SCCMSiteTakeover

__all__: list[str] = [
    "SCCMEnumerator",
    "SCCMCredentialExtraction",
    "SCCMClientPushAbuse",
    "SCCMAdminAbuse",
    "SCCMSiteTakeover",
]
