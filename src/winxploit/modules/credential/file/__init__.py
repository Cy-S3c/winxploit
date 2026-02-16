"""
winxploit.modules.credential.file - File-Based Credential Extraction
======================================================================

Modules for extracting credentials from configuration files, deployment
files, browser data, and command history on Windows targets.

Modules
-------

  - :class:`UnattendModule` -- Find and parse unattend.xml / sysprep.xml
    deployment files for plaintext credentials (T1552.001).

  - :class:`GPPModule` -- Decrypt Group Policy Preferences cPassword
    values from SYSVOL XML files (T1552.006, MS14-025).

  - :class:`WebConfigModule` -- Parse IIS web.config files for connection
    strings, appSettings, and identity impersonation credentials (T1552.001).

  - :class:`PSHistoryModule` -- Read PowerShell ConsoleHost_history.txt
    files and search for credential artifacts (T1552.003).

  - :class:`BrowserCredsModule` -- Extract saved credentials from
    Chrome, Edge, Firefox, and other browsers (T1555.003).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.credential.file.browser_creds import BrowserCredsModule
from winxploit.modules.credential.file.gpp import GPPModule
from winxploit.modules.credential.file.ps_history import PSHistoryModule
from winxploit.modules.credential.file.unattend import UnattendModule
from winxploit.modules.credential.file.web_config import WebConfigModule

__all__ = [
    "UnattendModule",
    "GPPModule",
    "WebConfigModule",
    "PSHistoryModule",
    "BrowserCredsModule",
]
