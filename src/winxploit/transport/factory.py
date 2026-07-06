"""
winxploit.transport.factory - Transport factory and connection pooling
=====================================================================

Provides:

* **TransportFactory** -- create transport instances by protocol name,
  inspect the capability matrix, and auto-detect available protocols for
  a given host.
* **TransportPool** -- per-host, per-protocol connection pool that reuses
  existing transports when possible and enforces a maximum pool size.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from winxploit.transport.base import (
    DEFAULT_PORTS,
    BaseTransport,
    ConnectionError,
    Credential,
    TransportCapability,
    TransportConfig,
    TransportProtocol,
)
from winxploit.transport.resilience import ResilientTransport, wrap_resilient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lazy imports -- each transport may depend on optional libraries.
# We import them on-demand so that the factory module itself never raises
# on import.
# ---------------------------------------------------------------------------

_TRANSPORT_CLASS_PATHS: dict[TransportProtocol, tuple[str, str]] = {
    TransportProtocol.SMB: ("winxploit.transport.smb", "SmbTransport"),
    TransportProtocol.WINRM: ("winxploit.transport.winrm", "WinrmTransport"),
    TransportProtocol.PSRP: ("winxploit.transport.psrp", "PsrpTransport"),
    TransportProtocol.WMI: ("winxploit.transport.wmi", "WmiTransport"),
    TransportProtocol.SSH: ("winxploit.transport.ssh", "SshTransport"),
    # DCOM, MSSQL, and RDP are not yet implemented -- entries can be added
    # here once their concrete transport classes exist.
}


def _load_transport_class(proto: TransportProtocol) -> type[BaseTransport]:
    """Dynamically import and return the concrete transport class."""
    if proto not in _TRANSPORT_CLASS_PATHS:
        raise ValueError(
            f"No transport implementation registered for protocol {proto.value!r}."
        )

    module_path, class_name = _TRANSPORT_CLASS_PATHS[proto]

    import importlib

    try:
        module = importlib.import_module(module_path)
    except ImportError as exc:
        raise ImportError(
            f"Cannot import transport module {module_path!r}: {exc}.  "
            f"Make sure the required dependencies are installed."
        ) from exc

    cls = getattr(module, class_name)
    return cls  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Capability matrix
# ---------------------------------------------------------------------------

CAPABILITY_MATRIX: dict[TransportProtocol, frozenset[TransportCapability]] = {
    TransportProtocol.SMB: frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
        TransportCapability.SHARE_ENUM,
    }),
    TransportProtocol.WINRM: frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    }),
    TransportProtocol.PSRP: frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    }),
    TransportProtocol.WMI: frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    }),
    TransportProtocol.SSH: frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
        TransportCapability.INTERACTIVE_SHELL,
        TransportCapability.PORT_FORWARD,
    }),
    TransportProtocol.DCOM: frozenset({
        TransportCapability.EXECUTE_CMD,
    }),
    TransportProtocol.MSSQL: frozenset({
        TransportCapability.EXECUTE_CMD,
    }),
    TransportProtocol.RDP: frozenset(),
}


def capabilities_for(proto: TransportProtocol) -> frozenset[TransportCapability]:
    """Return the set of capabilities for *proto*."""
    return CAPABILITY_MATRIX.get(proto, frozenset())


def protocols_with_capability(
    cap: TransportCapability,
) -> list[TransportProtocol]:
    """Return every protocol that advertises *cap*."""
    return [
        proto
        for proto, caps in CAPABILITY_MATRIX.items()
        if cap in caps
    ]


# ---------------------------------------------------------------------------
# Transport factory
# ---------------------------------------------------------------------------

class TransportFactory:
    """Creates and optionally caches transport instances.

    Usage::

        factory = TransportFactory()
        transport = factory.create(TransportProtocol.SMB)
        await transport.connect(config, cred)
    """

    def create(self, protocol: TransportProtocol) -> BaseTransport:
        """Instantiate a fresh (disconnected) transport for *protocol*.

        Raises :class:`ValueError` if no implementation is registered.
        Raises :class:`ImportError` if the underlying library is missing.
        """
        cls = _load_transport_class(protocol)
        return cls()

    def create_by_name(self, name: str) -> BaseTransport:
        """Instantiate a transport by its string name (case-insensitive).

        Example::

            transport = factory.create_by_name("smb")
        """
        try:
            proto = TransportProtocol(name.lower())
        except ValueError:
            raise ValueError(
                f"Unknown transport protocol name: {name!r}.  "
                f"Supported: {[p.value for p in TransportProtocol]}"
            ) from None

        return self.create(proto)

    @staticmethod
    def available_protocols() -> list[TransportProtocol]:
        """Return the list of protocols that have registered implementations."""
        return list(_TRANSPORT_CLASS_PATHS.keys())

    @staticmethod
    def default_port(protocol: TransportProtocol) -> int:
        """Return the default TCP port for *protocol*."""
        return DEFAULT_PORTS[protocol]


# ---------------------------------------------------------------------------
# Auto-detection
# ---------------------------------------------------------------------------

async def detect_protocols(
    host: str,
    *,
    protocols: list[TransportProtocol] | None = None,
    timeout: float = 2.0,
) -> list[TransportProtocol]:
    """Probe *host* and return a list of reachable transport protocols.

    For each candidate protocol, a TCP connect is attempted against the
    default port.  Only protocols whose port is reachable are returned.

    Parameters
    ----------
    host:
        Target hostname or IP address.
    protocols:
        Subset of protocols to probe.  Defaults to all registered ones.
    timeout:
        Per-port connect timeout in seconds.
    """
    if protocols is None:
        protocols = list(_TRANSPORT_CLASS_PATHS.keys())

    # Build (protocol, port) pairs.
    targets: list[tuple[TransportProtocol, int]] = [
        (proto, DEFAULT_PORTS[proto]) for proto in protocols
    ]

    asyncio.get_running_loop()

    async def _probe(proto: TransportProtocol, port: int) -> TransportProtocol | None:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
            writer.close()
            await writer.wait_closed()
            return proto
        except (TimeoutError, OSError, ConnectionRefusedError):
            return None

    results = await asyncio.gather(*[_probe(p, port) for p, port in targets])
    return [r for r in results if r is not None]


# ---------------------------------------------------------------------------
# Connection pool
# ---------------------------------------------------------------------------

@dataclass
class _PoolEntry:
    """A single pooled transport and its metadata."""
    transport: BaseTransport
    host: str
    protocol: TransportProtocol
    in_use: bool = False


class TransportPool:
    """Per-host, per-protocol connection pool.

    When a caller requests a transport for (host, protocol, credential),
    the pool first checks for an idle, still-alive connection.  If none
    is available (or the pool is empty), a new transport is created and
    connected.

    Usage::

        pool = TransportPool(max_per_key=3)
        transport = await pool.acquire(TransportProtocol.SMB, config, cred)
        ...
        await pool.release(transport)
    """

    def __init__(
        self,
        *,
        max_per_key: int = 5,
        factory: TransportFactory | None = None,
        resilient: bool = True,
    ) -> None:
        self._max_per_key = max_per_key
        self._factory = factory or TransportFactory()
        self._resilient = resilient
        # Keyed by (host, protocol.value)
        self._pool: dict[tuple[str, str], list[_PoolEntry]] = defaultdict(list)
        self._lock = asyncio.Lock()

    async def acquire(
        self,
        protocol: TransportProtocol,
        config: TransportConfig,
        credential: Credential,
    ) -> BaseTransport:
        """Obtain an active transport from the pool, or create a new one.

        The returned transport is marked *in-use* and will not be handed
        to another caller until :meth:`release` is called.
        """
        key = (config.host, protocol.value)

        async with self._lock:
            entries = self._pool[key]

            # Try to reuse an idle entry.
            for entry in entries:
                if not entry.in_use:
                    alive = await entry.transport.is_alive()
                    if alive:
                        entry.in_use = True
                        logger.debug("Pool hit for %s/%s", config.host, protocol.value)
                        return entry.transport
                    else:
                        # Dead connection -- discard.
                        entries.remove(entry)
                        break

            # No idle entry -- create a new one if below limit.
            if len(entries) >= self._max_per_key:
                # Evict the oldest idle entry.
                for entry in entries:
                    if not entry.in_use:
                        with contextlib.suppress(Exception):
                            await entry.transport.disconnect()
                        entries.remove(entry)
                        break
                else:
                    raise ConnectionError(
                        f"Transport pool exhausted for {config.host}/{protocol.value} "
                        f"(max {self._max_per_key} connections).",
                        protocol=protocol,
                    )

        # Create outside the lock so we do not block other keys.
        raw_transport = self._factory.create(protocol)

        # Wrap with resilience layer for automatic retry, reconnect,
        # keep-alive heartbeat, and circuit-breaker protection.
        if self._resilient:
            transport = wrap_resilient(
                raw_transport,
                config,
                keepalive_interval=30.0,
            )
        else:
            transport = raw_transport

        await transport.connect(config, credential)

        async with self._lock:
            entry = _PoolEntry(
                transport=transport,
                host=config.host,
                protocol=protocol,
                in_use=True,
            )
            self._pool[key].append(entry)

        logger.debug("Pool miss -- new connection for %s/%s", config.host, protocol.value)
        return transport

    async def release(self, transport: BaseTransport) -> None:
        """Return *transport* to the pool for reuse."""
        async with self._lock:
            for entries in self._pool.values():
                for entry in entries:
                    if entry.transport is transport:
                        entry.in_use = False
                        logger.debug(
                            "Released %s/%s back to pool.",
                            entry.host,
                            entry.protocol.value,
                        )
                        return

        # If we reach here the transport was not in the pool -- just disconnect.
        logger.warning("Released transport was not tracked by pool; disconnecting.")
        await transport.disconnect()

    async def close_all(self) -> None:
        """Disconnect and remove every transport in the pool."""
        async with self._lock:
            for entries in self._pool.values():
                for entry in entries:
                    with contextlib.suppress(Exception):
                        await entry.transport.disconnect()
            self._pool.clear()
        logger.info("Transport pool closed -- all connections released.")

    async def close_for_host(self, host: str) -> int:
        """Disconnect and remove every transport targeting *host*.

        Returns the number of connections closed.
        """
        count = 0
        async with self._lock:
            keys_to_remove: list[tuple[str, str]] = [
                k for k in self._pool if k[0] == host
            ]
            for key in keys_to_remove:
                for entry in self._pool[key]:
                    with contextlib.suppress(Exception):
                        await entry.transport.disconnect()
                    count += 1
                del self._pool[key]
        return count

    @property
    def stats(self) -> dict[str, Any]:
        """Return a snapshot of pool utilisation statistics."""
        total = 0
        in_use = 0
        idle = 0
        for entries in self._pool.values():
            for entry in entries:
                total += 1
                if entry.in_use:
                    in_use += 1
                else:
                    idle += 1
        return {"total": total, "in_use": in_use, "idle": idle}
