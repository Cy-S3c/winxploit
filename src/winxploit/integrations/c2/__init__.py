"""
winxploit.integrations.c2 - C2 Framework Bridges
==================================================

Provides bridge classes that allow Winxploit to interoperate with
external Command-and-Control frameworks.  Each bridge implements the
:class:`C2Bridge` abstract interface and can import/export sessions,
execute commands, and query the remote C2 for metadata.

Supported frameworks
--------------------

=============  ===============  ============================
Framework      Bridge class     Connection method
=============  ===============  ============================
Metasploit     MetasploitBridge msfrpcd msgpack-RPC (HTTP)
Sliver         SliverBridge     gRPC with mutual-TLS
Havoc          HavocBridge      HTTP / WebSocket API
=============  ===============  ============================

Quick start::

    from winxploit.integrations.c2 import MetasploitBridge

    bridge = MetasploitBridge(host="10.0.0.1", password="s3cr3t")
    await bridge.connect()
    sessions = await bridge.list_sessions()
    await bridge.disconnect()

Data classes
~~~~~~~~~~~~
:class:`C2Session`
    Snapshot of a session as reported by the external C2.
:class:`WinxploitSessionInfo`
    Lightweight data-transfer object for importing/exporting sessions.
:class:`ConnectionStatus`
    Health snapshot of a bridge connection.
:class:`CommandResult`
    Result of executing a command through a bridge.

Enumerations
~~~~~~~~~~~~
:class:`C2FrameworkType`, :class:`SessionType`, :class:`ImplantOS`,
:class:`ImplantArch`

Exceptions
~~~~~~~~~~
:class:`C2BridgeError`, :class:`C2ConnectionError`,
:class:`C2AuthenticationError`, :class:`C2SessionNotFoundError`,
:class:`C2CommandError`, :class:`C2TimeoutError`

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

# -- Base classes, data-classes, enums, and exceptions ----------------------
from winxploit.integrations.c2.base import (
    C2AuthenticationError,
    # Abstract base
    C2Bridge,
    # Exceptions
    C2BridgeError,
    C2CommandError,
    C2ConnectionError,
    # Enumerations
    C2FrameworkType,
    # Data-classes
    C2Session,
    C2SessionNotFoundError,
    C2TimeoutError,
    CommandResult,
    ConnectionStatus,
    ImplantArch,
    ImplantOS,
    SessionType,
    WinxploitSessionInfo,
)
from winxploit.integrations.c2.havoc import HavocBridge

# -- Concrete bridges ------------------------------------------------------
from winxploit.integrations.c2.metasploit import MetasploitBridge
from winxploit.integrations.c2.sliver import SliverBridge

__all__: list[str] = [
    # Abstract base
    "C2Bridge",
    # Enumerations
    "C2FrameworkType",
    "SessionType",
    "ImplantOS",
    "ImplantArch",
    # Data-classes
    "C2Session",
    "WinxploitSessionInfo",
    "ConnectionStatus",
    "CommandResult",
    # Exceptions
    "C2BridgeError",
    "C2ConnectionError",
    "C2AuthenticationError",
    "C2SessionNotFoundError",
    "C2CommandError",
    "C2TimeoutError",
    # Bridges
    "MetasploitBridge",
    "SliverBridge",
    "HavocBridge",
]
