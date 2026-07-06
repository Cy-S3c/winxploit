"""
winxploit.modules.ad.azure - Azure AD / Entra ID Attack Modules
================================================================

Modules for enumerating and attacking Azure AD / Entra ID hybrid
environments, including Azure AD Connect, Seamless SSO, PRT theft,
and managed identity abuse.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.ad.azure.aadc_exploit import AADConnectExploit
from winxploit.modules.ad.azure.enumerator import AzureADEnumerator
from winxploit.modules.ad.azure.managed_identity import ManagedIdentityAbuse
from winxploit.modules.ad.azure.prt_theft import PRTTheftModule
from winxploit.modules.ad.azure.seamless_sso import SeamlessSSOAbuse

__all__: list[str] = [
    "AzureADEnumerator",
    "PRTTheftModule",
    "AADConnectExploit",
    "SeamlessSSOAbuse",
    "ManagedIdentityAbuse",
]
