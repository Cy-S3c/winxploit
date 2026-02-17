"""
winxploit.payload - Payload Generation Engine
===============================================

Generates DLLs, executables, scripts, and shellcode wrappers for use
with Winxploit exploitation modules.  The :class:`PayloadFactory` is the
main entry point; it dispatches to format-specific template generators.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.payload.encoder import (
    base64_encode_ps,
    env_var_obfuscate_cmd,
    ipv4_encode,
    string_obfuscate_ps,
    uuid_encode,
    xor_encode,
)
from winxploit.payload.factory import (
    GeneratedPayload,
    PayloadFactory,
    PayloadFormat,
    PayloadType,
)

__all__: list[str] = [
    "PayloadFactory",
    "PayloadType",
    "PayloadFormat",
    "GeneratedPayload",
    "xor_encode",
    "base64_encode_ps",
    "uuid_encode",
    "ipv4_encode",
    "string_obfuscate_ps",
    "env_var_obfuscate_cmd",
]
