"""
winxploit.modules.lateral - Lateral Movement Modules
=====================================================

This package implements a comprehensive suite of lateral movement
techniques for Windows environments.  Each module provides a different
remote execution method with varying OPSEC profiles, prerequisites,
and detection signatures.

Modules
-------

Service-Based Execution:
    :class:`PsExecModule` -- PsExec-style service creation and execution
    via SMB (LOUD, service creation + named pipes).

    :class:`SmbExecModule` -- SMB-based service execution without binary
    upload (HIGH, service creation only).

WMI-Based Execution:
    :class:`WmiExecModule` -- WMI Win32_Process.Create() execution
    (MEDIUM, legitimate WMI protocol).

    :class:`WMIEventSubModule` -- WMI Event Subscription for persistent
    timed execution (HIGH, persistent WMI objects).

DCOM-Based Execution:
    :class:`DcomExecModule` -- DCOM lateral movement via MMC20,
    ShellWindows, and ShellBrowserWindow (MEDIUM).

Scheduled Task Execution:
    :class:`AtExecModule` -- Scheduled task creation and immediate
    execution (MEDIUM, task creation events).

Remote Management:
    :class:`WinRMLateralModule` -- WinRM/PowerShell remoting
    (LOW, legitimate management protocol).

    :class:`SSHLateralModule` -- SSH-based execution for Windows
    OpenSSH hosts (LOW, encrypted).

    :class:`RDPModule` -- RDP connect, session hijacking, and
    shadowing (MEDIUM, heavily logged).

Credential-Based Techniques:
    :class:`PassTheHashModule` -- NTLM hash-based authentication
    wrapper for any supported transport.

    :class:`PassTheTicketModule` -- Kerberos ticket injection for
    passwordless Kerberos authentication.

    :class:`OverpassTheHashModule` -- Convert NTLM hash to Kerberos
    TGT for stealthy Kerberos-based movement.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.lateral.atexec import AtExecModule
from winxploit.modules.lateral.dcomexec import DcomExecModule
from winxploit.modules.lateral.overpass_the_hash import OverpassTheHashModule
from winxploit.modules.lateral.pass_the_hash import PassTheHashModule
from winxploit.modules.lateral.pass_the_ticket import PassTheTicketModule
from winxploit.modules.lateral.psexec import PsExecModule
from winxploit.modules.lateral.rdp import RDPModule
from winxploit.modules.lateral.smbexec import SmbExecModule
from winxploit.modules.lateral.ssh_lateral import SSHLateralModule
from winxploit.modules.lateral.winrm_lateral import WinRMLateralModule
from winxploit.modules.lateral.wmi_event_sub import WMIEventSubModule
from winxploit.modules.lateral.wmiexec import WmiExecModule

__all__ = [
    # Service-based execution
    "PsExecModule",
    "SmbExecModule",
    # WMI-based execution
    "WmiExecModule",
    "WMIEventSubModule",
    # DCOM-based execution
    "DcomExecModule",
    # Scheduled task execution
    "AtExecModule",
    # Remote management
    "WinRMLateralModule",
    "SSHLateralModule",
    "RDPModule",
    # Credential-based techniques
    "PassTheHashModule",
    "PassTheTicketModule",
    "OverpassTheHashModule",
]
