"""
winxploit.modules.persistence - Persistence Modules
=====================================================

Modules that establish persistent access on compromised systems.
Each module implements a specific persistence technique, supports
artifact tracking, and provides cleanup capabilities.

Available modules:

    - ``registry_run``       -- HKCU/HKLM Run/RunOnce key persistence
    - ``scheduled_task``     -- Scheduled task with boot/logon/interval trigger
    - ``service_persist``    -- Windows service auto-start persistence
    - ``wmi_event``          -- WMI event subscription persistence
    - ``startup_folder``     -- Startup folder binary/shortcut/script
    - ``dll_hijack_persist`` -- DLL search order hijack persistence
    - ``com_hijack``         -- COM object CLSID hijacking
    - ``bitsadmin``          -- BITS job notification command persistence
    - ``netsh_helper``       -- Netsh helper DLL registration
    - ``winlogon_persist``   -- Winlogon Userinit/Shell/Notification Package
    - ``print_monitor``      -- Print Monitor DLL (spoolsv.exe / SYSTEM)
    - ``lsa_security_package`` -- LSA Security Support Provider
    - ``golden_ticket``      -- Kerberos Golden Ticket (domain persistence)
    - ``skeleton_key``       -- Skeleton key DC LSASS injection
"""

from winxploit.modules.persistence.bitsadmin import BITSPersistence
from winxploit.modules.persistence.com_hijack import COMHijackPersistence
from winxploit.modules.persistence.dll_hijack_persist import DLLHijackPersistence
from winxploit.modules.persistence.golden_ticket import GoldenTicketPersistence
from winxploit.modules.persistence.lsa_security_package import LSASecurityPackagePersistence
from winxploit.modules.persistence.netsh_helper import NetshHelperPersistence
from winxploit.modules.persistence.print_monitor import PrintMonitorPersistence
from winxploit.modules.persistence.registry_run import RegistryRunPersistence
from winxploit.modules.persistence.scheduled_task import ScheduledTaskPersistence
from winxploit.modules.persistence.service_persist import ServicePersistence
from winxploit.modules.persistence.skeleton_key import SkeletonKeyPersistence
from winxploit.modules.persistence.startup_folder import StartupFolderPersistence
from winxploit.modules.persistence.winlogon_persist import WinlogonPersistence
from winxploit.modules.persistence.wmi_event import WMIEventPersistence

__all__ = [
    "RegistryRunPersistence",
    "ScheduledTaskPersistence",
    "ServicePersistence",
    "WMIEventPersistence",
    "StartupFolderPersistence",
    "DLLHijackPersistence",
    "COMHijackPersistence",
    "BITSPersistence",
    "NetshHelperPersistence",
    "WinlogonPersistence",
    "PrintMonitorPersistence",
    "LSASecurityPackagePersistence",
    "GoldenTicketPersistence",
    "SkeletonKeyPersistence",
]
