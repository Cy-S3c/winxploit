"""
winxploit.utils.locale - Locale-Aware Windows Output Parsing
=============================================================

Provides robust parsing functions for Windows command output that work
correctly across English, German, French, Spanish, and Japanese locales.

Windows commands like ``whoami /priv``, ``systeminfo``, ``sc query``, and
``reg query`` produce locale-dependent output.  These helpers extract
structured data regardless of the display language.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Multi-locale constants
# ---------------------------------------------------------------------------

# SYSTEM user identity strings across Windows locales.
_SYSTEM_IDENTITIES: frozenset[str] = frozenset({
    # English
    "nt authority\\system",
    # German
    "nt-autorität\\system",
    "nt-autoritaet\\system",
    # French
    "autorite nt\\systeme",
    "autorité nt\\système",
    # Spanish
    "nt authority\\sistema",
    "entidad de nt\\system",
    # Japanese (katakana)
    "nt authority\\system",
    # Portuguese
    "autoridade nt\\system",
    "autoridade nt\\sistema",
    # Italian
    "nt authority\\system",
})

# Privilege state keywords across locales.
_ENABLED_KEYWORDS: frozenset[str] = frozenset({
    "enabled",          # English
    "aktiviert",        # German
    "activé",           # French
    "habilitado",       # Spanish
    "有効",             # Japanese
    "abilitato",        # Italian
    "ativado",          # Portuguese
})

_DISABLED_KEYWORDS: frozenset[str] = frozenset({
    "disabled",         # English
    "deaktiviert",      # German
    "désactivé",        # French
    "deshabilitado",    # Spanish
    "無効",             # Japanese
    "disabilitato",     # Italian
    "desativado",       # Portuguese
})

# Service state strings.
_SERVICE_RUNNING: frozenset[str] = frozenset({
    "running", "4",
    "wird ausgeführt",   # German
    "en cours d'exécution",  # French
    "en ejecución",      # Spanish
})

_SERVICE_STOPPED: frozenset[str] = frozenset({
    "stopped", "1",
    "beendet",           # German
    "arrêté",            # French
    "detenido",          # Spanish
})


# ---------------------------------------------------------------------------
# Dataclasses for parsed results
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class PrivilegeInfo:
    """Parsed privilege from ``whoami /priv`` output."""
    name: str
    description: str = ""
    enabled: bool = False


@dataclass(slots=True)
class ServiceInfo:
    """Parsed service from ``sc query`` or ``sc qc`` output."""
    name: str
    display_name: str = ""
    state: str = "unknown"
    start_type: str = ""
    binary_path: str = ""
    pid: int = 0


@dataclass(slots=True)
class RegistryValue:
    """Parsed registry value from ``reg query`` output."""
    name: str
    type: str = "REG_SZ"
    data: str = ""


@dataclass(slots=True)
class SystemInfoData:
    """Parsed ``systeminfo`` output."""
    hostname: str = ""
    os_name: str = ""
    os_version: str = ""
    os_build: str = ""
    architecture: str = ""
    domain: str = ""
    hotfixes: list[str] = field(default_factory=list)
    raw_fields: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Parsing functions
# ---------------------------------------------------------------------------


def is_system_user(whoami_output: str) -> bool:
    """Check if whoami output indicates SYSTEM context (any locale).

    Args:
        whoami_output: Raw output from ``whoami`` command.

    Returns:
        ``True`` if the current user is SYSTEM.
    """
    normalized = whoami_output.strip().lower()
    for identity in _SYSTEM_IDENTITIES:
        if identity in normalized:
            return True
    return False


def parse_whoami_priv(stdout: str) -> list[PrivilegeInfo]:
    """Parse ``whoami /priv`` output across locales.

    Extracts privilege names and their enabled/disabled state from the
    tabular output.  Works with English, German, French, Spanish, and
    Japanese Windows.

    Args:
        stdout: Raw output from ``whoami /priv``.

    Returns:
        List of :class:`PrivilegeInfo` objects.
    """
    privileges: list[PrivilegeInfo] = []

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Privilege names always start with "Se" (e.g., SeDebugPrivilege).
        # This is locale-independent as privilege technical names are English.
        if not re.match(r"Se\w+Privilege", stripped):
            continue

        # Split into privilege name and the rest.
        parts = stripped.split()
        if len(parts) < 2:
            continue

        priv_name = parts[0]
        rest = " ".join(parts[1:]).lower()

        # Determine enabled/disabled by checking locale keywords.
        # Check DISABLED first because some disabled keywords contain
        # enabled keywords as substrings (e.g., German "Deaktiviert"
        # contains "aktiviert").
        enabled = False
        disabled_found = False
        for kw in _DISABLED_KEYWORDS:
            if kw in rest:
                disabled_found = True
                break
        if not disabled_found:
            for kw in _ENABLED_KEYWORDS:
                if kw in rest:
                    enabled = True
                    break

        # Extract description (everything between name and state keyword).
        description = ""
        for kw in (*_DISABLED_KEYWORDS, *_ENABLED_KEYWORDS):
            idx = rest.find(kw)
            if idx > 0:
                description = " ".join(parts[1:])[:idx].strip()
                break

        privileges.append(PrivilegeInfo(
            name=priv_name,
            description=description,
            enabled=enabled,
        ))

    return privileges


def parse_systeminfo(stdout: str) -> SystemInfoData:
    """Parse ``systeminfo`` output across locales.

    Uses a field-matching approach that works with localized field names
    by looking for key patterns rather than exact strings.

    Args:
        stdout: Raw output from ``systeminfo``.

    Returns:
        Populated :class:`SystemInfoData`.
    """
    result = SystemInfoData()
    raw: dict[str, str] = {}

    current_key = ""
    for line in stdout.splitlines():
        # Field lines have a colon separator with the key left-aligned.
        if ":" in line and not line.startswith(" "):
            key, _, val = line.partition(":")
            key = key.strip()
            val = val.strip()
            raw[key] = val
            current_key = key
        elif current_key and line.startswith(" "):
            # Continuation line (e.g., hotfix list).
            raw[current_key] += "\n" + line.strip()

    result.raw_fields = raw

    # Match fields by pattern (locale-independent where possible).
    for key, val in raw.items():
        key_lower = key.lower()

        # Hostname: "Host Name", "Hostname", "Computername"
        if any(kw in key_lower for kw in ("host name", "hostname", "computername", "nom de l'hôte", "computador")):
            result.hostname = val

        # OS Name
        elif any(kw in key_lower for kw in ("os name", "betriebssystemname", "nom du système", "nombre del so")):
            result.os_name = val

        # OS Version
        elif any(kw in key_lower for kw in ("os version", "betriebssystemversion", "version du système", "versión del so")):
            result.os_version = val
            # Extract build number from version string.
            build_match = re.search(r"(\d+\.\d+\.\d+)", val)
            if build_match:
                result.os_build = build_match.group(1)

        # Architecture: "System Type", "Systemtyp"
        elif any(kw in key_lower for kw in ("system type", "systemtyp", "type du système", "tipo de sistema")):
            result.architecture = val

        # Domain
        elif any(kw in key_lower for kw in ("domain", "domäne", "domaine", "dominio")):
            result.domain = val

        # Hotfixes
        elif any(kw in key_lower for kw in ("hotfix", "correctif", "revisión")):
            hotfix_lines = val.split("\n")
            for hf_line in hotfix_lines:
                kb_match = re.search(r"(KB\d+)", hf_line, re.IGNORECASE)
                if kb_match:
                    result.hotfixes.append(kb_match.group(1).upper())

    return result


def parse_sc_query(stdout: str) -> list[ServiceInfo]:
    """Parse ``sc query`` or ``sc query state= all`` output.

    Handles locale differences in field names and state descriptions.

    Args:
        stdout: Raw output from ``sc query``.

    Returns:
        List of :class:`ServiceInfo` objects.
    """
    services: list[ServiceInfo] = []
    current: dict[str, str] = {}

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            if current:
                svc = _build_service_info(current)
                if svc.name:
                    services.append(svc)
                current = {}
            continue

        if ":" in stripped:
            key, _, val = stripped.partition(":")
            current[key.strip().upper()] = val.strip()

    # Handle last entry.
    if current:
        svc = _build_service_info(current)
        if svc.name:
            services.append(svc)

    return services


def _build_service_info(fields: dict[str, str]) -> ServiceInfo:
    """Build ServiceInfo from parsed field dict."""
    svc = ServiceInfo(name="")

    for key, val in fields.items():
        key_upper = key.upper()
        if "SERVICE_NAME" in key_upper or "DIENSTNAME" in key_upper:
            svc.name = val
        elif "DISPLAY_NAME" in key_upper or "ANZEIGENAME" in key_upper:
            svc.display_name = val
        elif "STATE" in key_upper or "STATUS" in key_upper or "ZUSTAND" in key_upper:
            state_lower = val.lower()
            if any(kw in state_lower for kw in _SERVICE_RUNNING):
                svc.state = "running"
            elif any(kw in state_lower for kw in _SERVICE_STOPPED):
                svc.state = "stopped"
            else:
                svc.state = state_lower
            # Extract PID if present.
            pid_match = re.search(r"\(PID[:\s]*(\d+)\)", val, re.IGNORECASE)
            if pid_match:
                svc.pid = int(pid_match.group(1))
        elif "BINARY" in key_upper or "BINÄR" in key_upper or "BINAIRE" in key_upper:
            svc.binary_path = val
        elif "START_TYPE" in key_upper or "STARTTYP" in key_upper:
            svc.start_type = val

    return svc


def parse_reg_query(stdout: str) -> list[RegistryValue]:
    """Parse ``reg query`` output across locales.

    Handles both ``REG_SZ``, ``REG_DWORD``, ``REG_MULTI_SZ``, etc.

    Args:
        stdout: Raw output from ``reg query``.

    Returns:
        List of :class:`RegistryValue` objects.
    """
    values: list[RegistryValue] = []

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Registry values are formatted as:
        #   ValueName    REG_TYPE    Data
        # Skip key path lines (start with HKEY_ or HKU or similar).
        if stripped.startswith(("HKEY_", "HKU\\", "HKLM\\", "HKCR\\")):
            continue

        # Try to split into name, type, data.
        parts = stripped.split(None, 2)
        if len(parts) >= 3 and parts[1].startswith("REG_"):
            values.append(RegistryValue(
                name=parts[0],
                type=parts[1],
                data=parts[2],
            ))
        elif len(parts) >= 2 and parts[1].startswith("REG_"):
            values.append(RegistryValue(
                name=parts[0],
                type=parts[1],
                data="",
            ))

    return values


def get_reg_value(stdout: str, value_name: str) -> str | None:
    """Extract a specific registry value from ``reg query`` output.

    Args:
        stdout: Raw output from ``reg query``.
        value_name: Name of the value to find (case-insensitive).

    Returns:
        The value data as string, or ``None`` if not found.
    """
    for rv in parse_reg_query(stdout):
        if rv.name.lower() == value_name.lower():
            return rv.data
    return None


def get_reg_dword(stdout: str, value_name: str) -> int | None:
    """Extract a DWORD registry value as integer.

    Handles both hex (``0x1``) and decimal (``1``) representations.

    Args:
        stdout: Raw output from ``reg query``.
        value_name: Name of the DWORD value.

    Returns:
        Integer value, or ``None`` if not found.
    """
    data = get_reg_value(stdout, value_name)
    if data is None:
        return None

    data = data.strip()
    try:
        if data.lower().startswith("0x"):
            return int(data, 16)
        return int(data)
    except ValueError:
        return None


def parse_tasklist(stdout: str) -> list[dict[str, Any]]:
    """Parse ``tasklist`` output across locales.

    Works with both CSV mode (``tasklist /FO CSV /NH``) and default
    tabular mode.

    Args:
        stdout: Raw output from ``tasklist``.

    Returns:
        List of dicts with keys: ``name``, ``pid``, ``session``,
        ``mem_usage``.
    """
    processes: list[dict[str, Any]] = []

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # CSV mode: "name","pid","session","session#","mem"
        if stripped.startswith('"'):
            parts = [p.strip('"') for p in stripped.split('","')]
            if len(parts) >= 2:
                try:
                    pid = int(parts[1])
                except ValueError:
                    continue
                processes.append({
                    "name": parts[0],
                    "pid": pid,
                    "session": parts[2] if len(parts) > 2 else "",
                    "mem_usage": parts[-1] if len(parts) > 3 else "",
                })
            continue

        # Tabular mode: split by 2+ spaces.
        # Skip header/separator lines.
        if "===" in stripped or stripped.startswith("Image Name") or stripped.startswith("Abbildname"):
            continue

        # Process lines have exe name then PID.
        match = re.match(
            r"^(\S+\.exe)\s+(\d+)\s+(.+?)(?:\s+(\d[\d,.\s]*\s*[KMG]?))?$",
            stripped,
            re.IGNORECASE,
        )
        if match:
            processes.append({
                "name": match.group(1),
                "pid": int(match.group(2)),
                "session": match.group(3).strip() if match.group(3) else "",
                "mem_usage": match.group(4).strip() if match.group(4) else "",
            })

    return processes


def find_process_by_name(
    stdout: str, process_name: str,
) -> list[dict[str, Any]]:
    """Find processes by name in tasklist output.

    Args:
        stdout: Raw output from ``tasklist``.
        process_name: Process name to search for (case-insensitive).

    Returns:
        List of matching process dicts.
    """
    procs = parse_tasklist(stdout)
    name_lower = process_name.lower()
    return [p for p in procs if p["name"].lower() == name_lower]


def sanitize_command_arg(value: str) -> str:
    """Sanitize a string for safe use in Windows command arguments.

    Prevents command injection by escaping or rejecting dangerous characters.

    Args:
        value: The raw user-provided string.

    Returns:
        Sanitized string safe for command-line use.

    Raises:
        ValueError: If the value contains characters that cannot be safely
            escaped (null bytes, pipe chains, etc.).
    """
    if "\x00" in value:
        raise ValueError("Null bytes not allowed in command arguments")

    # Reject obvious injection patterns.
    _INJECTION_PATTERNS = (
        "&&", "||", ";", "|", "`", "$(", "\n", "\r",
    )
    for pattern in _INJECTION_PATTERNS:
        if pattern in value:
            raise ValueError(
                f"Potentially dangerous character sequence {pattern!r} in argument"
            )

    # Escape double quotes for cmd.exe context.
    return value.replace('"', '\\"')
