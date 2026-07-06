"""
winxploit.relay - NTLM Relay Server Engine
===========================================

Core infrastructure for capturing and relaying NTLM authentication.
Integrates with Impacket's relay framework to provide SMB and HTTP
listeners, relay attack execution (RBCD, Shadow Credentials, ADCS ESC8,
SMB exec, machine account creation), and Net-NTLM hash capture with
hashcat/john export.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.relay.attacks import (
    ADCSRelayAttack,
    LDAPAddComputerAttack,
    LDAPRBCDAttack,
    LDAPShadowCredAttack,
    RelayResult,
    SMBExecAttack,
)
from winxploit.relay.capture import HashCapture, NetNTLMHash, NetNTLMVersion
from winxploit.relay.server import RelayAttack, RelayConfig, RelayServer

__all__: list[str] = [
    "ADCSRelayAttack",
    "HashCapture",
    "LDAPAddComputerAttack",
    "LDAPRBCDAttack",
    "LDAPShadowCredAttack",
    "NetNTLMHash",
    "NetNTLMVersion",
    "RelayAttack",
    "RelayConfig",
    "RelayResult",
    "RelayServer",
    "SMBExecAttack",
]
