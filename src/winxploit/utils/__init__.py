"""
winxploit.utils - Utility Modules
==================================

Shared utility functions and helpers for the Winxploit framework:

- :mod:`~winxploit.utils.logging` -- Rich-based logging with console and file
  handlers.
- :mod:`~winxploit.utils.network` -- DNS resolution, port scanning, CIDR
  parsing, and local-interface discovery.
- :mod:`~winxploit.utils.crypto` -- NTLM / LM hashing, HMAC-MD5, random
  string generation, and file checksums.
- :mod:`~winxploit.utils.formatting` -- Rich-based tables, panels, banners,
  and coloured message helpers.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.utils.crypto import (
    compute_hmac_md5,
    compute_md4,
    lm_hash,
    ntlm_hash,
    random_string,
    sha256_file,
)
from winxploit.utils.formatting import (
    banner,
    error,
    format_credential,
    format_host,
    format_module_info,
    format_session,
    format_table,
    info,
    success,
    warning,
)
from winxploit.utils.locale import (
    is_system_user,
    parse_reg_query,
    parse_sc_query,
    parse_systeminfo,
    parse_tasklist,
    parse_whoami_priv,
    sanitize_command_arg,
)
from winxploit.utils.logging import get_logger, setup_logging
from winxploit.utils.network import (
    get_local_interface,
    get_local_ip,
    is_port_open,
    parse_target_range,
    resolve_host,
)

__all__: list[str] = [
    # locale
    "is_system_user",
    "parse_reg_query",
    "parse_sc_query",
    "parse_systeminfo",
    "parse_tasklist",
    "parse_whoami_priv",
    "sanitize_command_arg",
    # logging
    "get_logger",
    "setup_logging",
    # network
    "get_local_interface",
    "get_local_ip",
    "is_port_open",
    "parse_target_range",
    "resolve_host",
    # crypto
    "compute_hmac_md5",
    "compute_md4",
    "lm_hash",
    "ntlm_hash",
    "random_string",
    "sha256_file",
    # formatting
    "banner",
    "error",
    "format_credential",
    "format_host",
    "format_module_info",
    "format_session",
    "format_table",
    "info",
    "success",
    "warning",
]
