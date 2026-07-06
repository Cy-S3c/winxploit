"""
winxploit.transport - Transport layer
=====================================

The transport package provides a protocol-agnostic interface for remote
interaction with Windows (and SSH) hosts.  Every concrete transport
implements :class:`BaseTransport` and can be instantiated via
:class:`TransportFactory`.

Supported protocols
-------------------

==========  ========  =============  ===================
Protocol    Default   Library        Notes
==========  ========  =============  ===================
SMB         445       impacket       smbexec-style exec
WinRM       5985      pywinrm        cmd + PowerShell (WinRS)
PSRP        5985      pypsrp         Native PowerShell Remoting
WMI         135       impacket       Win32_Process.Create
SSH         22        paramiko       SFTP + shell + fwd
==========  ========  =============  ===================

Quick start::

    from winxploit.transport import TransportFactory, TransportProtocol

    factory = TransportFactory()
    smb = factory.create(TransportProtocol.SMB)
    await smb.connect(config, credential)
    result = await smb.execute("whoami")
    await smb.disconnect()

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

# Base abstractions and data-classes
from winxploit.transport.base import (
    # Default port map
    DEFAULT_PORTS,
    AuthenticationError,
    AuthMethod,
    BaseTransport,
    CommandExecutionError,
    CommandResult,
    ConnectionError,
    Credential,
    FileTransferError,
    TimeoutError,
    TransportCapability,
    TransportConfig,
    # Exception hierarchy
    TransportError,
    TransportProtocol,
    default_port_for,
)

# Factory and pooling
from winxploit.transport.factory import (
    CAPABILITY_MATRIX,
    TransportFactory,
    TransportPool,
    capabilities_for,
    detect_protocols,
    protocols_with_capability,
)

__all__: list[str] = [
    # Enums
    "AuthMethod",
    "TransportProtocol",
    "TransportCapability",
    # Data-classes
    "CommandResult",
    "Credential",
    "TransportConfig",
    # Defaults
    "DEFAULT_PORTS",
    "default_port_for",
    # Abstract base
    "BaseTransport",
    # Factory / pool
    "TransportFactory",
    "TransportPool",
    "CAPABILITY_MATRIX",
    "capabilities_for",
    "detect_protocols",
    "protocols_with_capability",
    # Exceptions
    "TransportError",
    "ConnectionError",
    "AuthenticationError",
    "CommandExecutionError",
    "FileTransferError",
    "TimeoutError",
]
