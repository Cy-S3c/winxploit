"""
winxploit.modules.credential.registry - Registry Credential Extraction
========================================================================

Modules for extracting credentials stored in Windows registry keys
by various applications and system configurations.

Modules
-------

  - :class:`AutologonModule` -- Extract Windows AutoLogon credentials
    (DefaultPassword) from the Winlogon registry key (T1552.002).

  - :class:`PuTTYModule` -- Extract saved session credentials from
    PuTTY, WinSCP, and FileZilla (T1552.002, T1552.001).

  - :class:`VNCModule` -- Extract and decrypt VNC stored passwords
    from RealVNC, TightVNC, UltraVNC, and TigerVNC (T1552.002).

  - :class:`WiFiModule` -- Extract WiFi profile passwords (WPA/WPA2
    PSK) using netsh wlan (T1552.002).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.credential.registry.autologon import AutologonModule
from winxploit.modules.credential.registry.putty import PuTTYModule
from winxploit.modules.credential.registry.vnc import VNCModule
from winxploit.modules.credential.registry.wifi import WiFiModule

__all__ = [
    "AutologonModule",
    "PuTTYModule",
    "VNCModule",
    "WiFiModule",
]
