"""
winxploit.utils.network - Network Utilities
=============================================

Host resolution, port probing, local-interface discovery, and target-range
parsing for the Winxploit framework.

All functions are synchronous (suitable for calling from both sync and
async contexts via ``asyncio.to_thread``).  Network I/O is bounded by
explicit timeouts.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from typing import Final

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT: Final[float] = 3.0
"""Default timeout in seconds for network probes."""


def resolve_host(host: str) -> str:
    """Resolve a hostname to its first IPv4 address.

    If *host* is already a valid IP address it is returned unchanged.

    Parameters
    ----------
    host:
        Hostname or IP address string.

    Returns
    -------
    str
        IPv4 address as a dotted-decimal string.

    Raises
    ------
    socket.gaierror
        If DNS resolution fails.
    """
    # Fast path: already an IP
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    # Resolve via system DNS
    results = socket.getaddrinfo(
        host, None, socket.AF_INET, socket.SOCK_STREAM
    )
    if not results:
        raise socket.gaierror(f"Unable to resolve host: {host}")

    ip = results[0][4][0]
    logger.debug("Resolved %s -> %s", host, ip)
    return ip


def is_port_open(
    host: str,
    port: int,
    timeout: float = _DEFAULT_TIMEOUT,
) -> bool:
    """Check whether a TCP port is accepting connections.

    Parameters
    ----------
    host:
        Target IP or hostname.
    port:
        TCP port number (1-65535).
    timeout:
        Connection timeout in seconds.

    Returns
    -------
    bool
        ``True`` if the port is open.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, TimeoutError):
        return False


def get_local_ip() -> str:
    """Determine the local IP address used for outgoing connections.

    Creates a UDP socket directed at a public DNS server (no data is sent)
    to discover the OS-selected source address.  Falls back to the loopback
    address if no network is available.

    Returns
    -------
    str
        Local IPv4 address as a dotted-decimal string.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # Connect to a well-known address -- no traffic is sent.
            sock.connect(("8.8.8.8", 53))
            ip: str = sock.getsockname()[0]
            return ip
    except OSError:
        return "127.0.0.1"


def get_local_interface() -> str:
    """Return the name of the default network interface.

    Inspects ``/proc/net/route`` on Linux to find the interface associated
    with the default gateway.  Falls back to ``"lo"`` if detection fails.

    Returns
    -------
    str
        Interface name (e.g. ``"eth0"``, ``"ens33"``).
    """
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for line in fh:
                fields = line.strip().split()
                if len(fields) >= 2 and fields[1] == "00000000":
                    iface = fields[0]
                    logger.debug("Default interface: %s", iface)
                    return iface
    except (FileNotFoundError, PermissionError, OSError):
        pass

    # Fallback: try netifaces if available
    try:
        import netifaces  # type: ignore[import-untyped]

        gws = netifaces.gateways()
        default_gw = gws.get("default", {})
        if netifaces.AF_INET in default_gw:
            iface = default_gw[netifaces.AF_INET][1]
            logger.debug("Default interface (netifaces): %s", iface)
            return iface
    except ImportError:
        pass

    return "lo"


def parse_target_range(target_str: str) -> list[str]:
    """Parse a target specification into a flat list of IP addresses.

    Supported formats:

    * **Single IP**: ``"192.168.1.10"``
    * **CIDR notation**: ``"192.168.1.0/24"``
    * **Hyphen range**: ``"192.168.1.1-50"`` (last octet range)
    * **Comma-separated**: ``"192.168.1.1,192.168.1.5,10.0.0.1"``
    * **Mixed**: ``"192.168.1.0/24,10.0.0.1-10"``
    * **Hostname**: resolved to a single IP.

    Parameters
    ----------
    target_str:
        Whitespace-trimmed target specification string.

    Returns
    -------
    list[str]
        Deduplicated, sorted list of IPv4 address strings.

    Raises
    ------
    ValueError
        If a segment cannot be parsed.
    """
    results: set[str] = set()

    # Split on commas and optional whitespace
    segments = [s.strip() for s in target_str.split(",") if s.strip()]

    for segment in segments:
        ips = _parse_segment(segment)
        results.update(ips)

    sorted_results = sorted(results, key=_ip_sort_key)
    logger.debug(
        "Parsed target range %r -> %d host(s)", target_str, len(sorted_results)
    )
    return sorted_results


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _parse_segment(segment: str) -> list[str]:
    """Parse a single target segment (no commas)."""
    segment = segment.strip()

    # CIDR notation
    if "/" in segment:
        try:
            network = ipaddress.ip_network(segment, strict=False)
            return [str(addr) for addr in network.hosts()] or [str(network.network_address)]
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR notation: {segment!r}") from exc

    # Hyphen range in last octet: "192.168.1.1-50"
    if "-" in segment:
        return _parse_range(segment)

    # Single IP
    try:
        ipaddress.ip_address(segment)
        return [segment]
    except ValueError:
        pass

    # Hostname -- resolve
    try:
        ip = resolve_host(segment)
        return [ip]
    except (socket.gaierror, OSError) as exc:
        raise ValueError(f"Cannot resolve target: {segment!r}") from exc


def _parse_range(segment: str) -> list[str]:
    """Parse a hyphen-range like ``192.168.1.1-50`` or ``192.168.1.1-192.168.1.50``."""
    parts = segment.split("-", 1)
    start_str = parts[0].strip()
    end_str = parts[1].strip()

    # Full IP range: "192.168.1.1-192.168.1.50"
    try:
        start_ip = ipaddress.IPv4Address(start_str)
        end_ip = ipaddress.IPv4Address(end_str)
        if int(end_ip) < int(start_ip):
            raise ValueError(
                f"Range end {end_ip} is before start {start_ip}"
            )
        return [
            str(ipaddress.IPv4Address(i))
            for i in range(int(start_ip), int(end_ip) + 1)
        ]
    except ipaddress.AddressValueError:
        pass

    # Last-octet range: "192.168.1.1-50"
    try:
        start_ip = ipaddress.IPv4Address(start_str)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid range start: {start_str!r}") from exc

    try:
        end_octet = int(end_str)
    except ValueError as exc:
        raise ValueError(
            f"Invalid range end (expected integer): {end_str!r}"
        ) from exc

    if not 0 <= end_octet <= 255:
        raise ValueError(f"Range end octet out of bounds: {end_octet}")

    octets = str(start_ip).split(".")
    start_octet = int(octets[3])
    prefix = ".".join(octets[:3])

    if end_octet < start_octet:
        raise ValueError(
            f"Range end octet {end_octet} is less than start {start_octet}"
        )

    return [f"{prefix}.{i}" for i in range(start_octet, end_octet + 1)]


def _ip_sort_key(ip_str: str) -> tuple[int, ...]:
    """Return a tuple of integers for natural IP sorting."""
    try:
        return tuple(int(o) for o in ip_str.split("."))
    except ValueError:
        return (999, 999, 999, 999)
