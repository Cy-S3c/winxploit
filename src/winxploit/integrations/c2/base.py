"""
winxploit.integrations.c2.base - C2 Bridge Abstract Base
=========================================================

Defines the abstract interface that every C2 bridge must implement, along
with the shared data-classes used to shuttle session metadata between
Winxploit and external Command-and-Control frameworks.

Concrete implementations live in sibling modules:

* :class:`~winxploit.integrations.c2.metasploit.MetasploitBridge`
* :class:`~winxploit.integrations.c2.sliver.SliverBridge`
* :class:`~winxploit.integrations.c2.havoc.HavocBridge`

Usage
-----
::

    from winxploit.integrations.c2.metasploit import MetasploitBridge

    bridge = MetasploitBridge(host="10.0.0.1", password="s3cr3t")
    connected = await bridge.connect()
    sessions = await bridge.list_sessions()

    for sess in sessions:
        print(f"{sess.session_id}  {sess.target_host}  {sess.username}")

    info = await bridge.import_session(sessions[0].session_id)
    print(info)

    await bridge.disconnect()

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import abc
import enum
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("winxploit.integrations.c2")

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class C2FrameworkType(enum.Enum):
    """Known C2 frameworks that Winxploit can bridge to."""

    METASPLOIT = "metasploit"
    SLIVER = "sliver"
    HAVOC = "havoc"
    COBALT_STRIKE = "cobalt_strike"
    MYTHIC = "mythic"
    CUSTOM = "custom"


class SessionType(enum.Enum):
    """High-level categories of remote implant session types."""

    METERPRETER = "meterpreter"
    SHELL = "shell"
    BEACON = "beacon"
    DEMON = "demon"
    INTERACTIVE = "interactive"
    UNKNOWN = "unknown"


class ImplantOS(enum.Enum):
    """Operating-system families reported by implants."""

    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    BSD = "bsd"
    UNKNOWN = "unknown"


class ImplantArch(enum.Enum):
    """CPU architectures reported by implants."""

    X86 = "x86"
    X64 = "x64"
    ARM = "arm"
    ARM64 = "arm64"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Data-classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class C2Session:
    """Snapshot of a single session as reported by the external C2.

    Attributes
    ----------
    session_id:
        Native identifier within the C2 framework (int or UUID string,
        always stored as ``str``).
    session_type:
        Categorised session type.
    target_host:
        IP address or hostname of the compromised machine.
    target_port:
        Local port on the target (may be ``0`` if unknown).
    username:
        User context under which the implant runs.
    arch:
        CPU architecture of the implant process.
    os:
        Operating-system family of the target.
    os_info:
        Free-form OS description string reported by the implant.
    process_name:
        Name of the process hosting the implant (e.g. ``explorer.exe``).
    process_id:
        PID of the implant process.
    last_checkin:
        UTC timestamp of the most recent check-in from the implant.
    is_alive:
        Whether the C2 considers this session alive right now.
    extra:
        Additional framework-specific metadata.
    """

    session_id: str
    session_type: SessionType = SessionType.UNKNOWN
    target_host: str = ""
    target_port: int = 0
    username: str = ""
    arch: ImplantArch = ImplantArch.UNKNOWN
    os: ImplantOS = ImplantOS.UNKNOWN
    os_info: str = ""
    process_name: str = ""
    process_id: int = 0
    last_checkin: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    is_alive: bool = True
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WinxploitSessionInfo:
    """Minimal session descriptor used when importing/exporting sessions.

    This is *not* a full :class:`~winxploit.session.Session` -- it is a
    lightweight data-transfer object that carries enough information for
    the :class:`~winxploit.session.SessionManager` to initialise a real
    session.

    Attributes
    ----------
    host:
        Target IP address or hostname.
    port:
        Target port.
    transport:
        Transport protocol name (``smb``, ``winrm``, ``ssh``, ``wmi``,
        ``meterpreter``, ``beacon``, ...).
    user_context:
        Windows identity string (``DOMAIN\\User``).
    integrity_level:
        Mandatory integrity level (``Medium``, ``High``, ``System``).
    session_id:
        A local identifier assigned during import.
    os_info:
        Free-form OS description string.
    arch:
        CPU architecture string.
    source_framework:
        Name of the originating C2 framework.
    source_session_id:
        The native session identifier inside the C2 framework.
    extra:
        Additional framework-specific metadata.
    """

    host: str
    port: int = 0
    transport: str = ""
    user_context: str = ""
    integrity_level: str = "Medium"
    session_id: str = ""
    os_info: str = ""
    arch: str = ""
    source_framework: str = ""
    source_session_id: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ConnectionStatus:
    """Represents the current health of a C2 bridge connection.

    Attributes
    ----------
    connected:
        ``True`` when a live authenticated session exists.
    framework:
        Name of the C2 framework (``metasploit``, ``sliver``, ...).
    version:
        Version string of the remote framework, if known.
    endpoint:
        URI or address of the remote endpoint.
    last_check:
        UTC timestamp of the last successful health-check.
    latency_ms:
        Round-trip time of the most recent health-check in milliseconds.
    error:
        Human-readable error string if the connection is unhealthy.
    """

    connected: bool
    framework: str = ""
    version: str = ""
    endpoint: str = ""
    last_check: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    latency_ms: float = 0.0
    error: str = ""


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Result of executing a command on an implant session.

    Attributes
    ----------
    stdout:
        Standard output (or combined output if the implant does not
        distinguish streams).
    stderr:
        Standard error output.
    return_code:
        Process exit code (``-1`` if unavailable).
    session_id:
        The C2-native session identifier the command ran on.
    duration_ms:
        Wall-clock execution time in milliseconds.
    """

    stdout: str = ""
    stderr: str = ""
    return_code: int = -1
    session_id: str = ""
    duration_ms: float = 0.0


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class C2BridgeError(Exception):
    """Base exception for all C2 bridge errors."""


class C2ConnectionError(C2BridgeError):
    """Raised when a bridge cannot connect or loses its connection."""


class C2AuthenticationError(C2BridgeError):
    """Raised when authentication to the C2 framework fails."""


class C2SessionNotFoundError(C2BridgeError):
    """Raised when a referenced session does not exist."""


class C2CommandError(C2BridgeError):
    """Raised when a command executed through the C2 bridge fails."""


class C2TimeoutError(C2BridgeError):
    """Raised when an operation exceeds its timeout."""


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------


def _parse_arch(raw: str) -> ImplantArch:
    """Normalise an architecture string to an :class:`ImplantArch`.

    Handles common aliases such as ``amd64``, ``i386``, ``aarch64`` etc.
    """
    normalised = raw.strip().lower()
    mapping: dict[str, ImplantArch] = {
        "x64": ImplantArch.X64,
        "x86_64": ImplantArch.X64,
        "amd64": ImplantArch.X64,
        "x86": ImplantArch.X86,
        "i386": ImplantArch.X86,
        "i686": ImplantArch.X86,
        "arm": ImplantArch.ARM,
        "armv7l": ImplantArch.ARM,
        "arm64": ImplantArch.ARM64,
        "aarch64": ImplantArch.ARM64,
    }
    return mapping.get(normalised, ImplantArch.UNKNOWN)


def _parse_os(raw: str) -> ImplantOS:
    """Normalise an OS string to an :class:`ImplantOS`."""
    normalised = raw.strip().lower()
    if "windows" in normalised or "win" in normalised:
        return ImplantOS.WINDOWS
    if "linux" in normalised:
        return ImplantOS.LINUX
    if "darwin" in normalised or "macos" in normalised or "osx" in normalised:
        return ImplantOS.MACOS
    if "bsd" in normalised:
        return ImplantOS.BSD
    return ImplantOS.UNKNOWN


def _utcnow() -> datetime:
    """Return the current time in UTC with timezone info."""
    return datetime.now(UTC)


def _epoch_to_utc(epoch: float | int) -> datetime:
    """Convert a Unix epoch timestamp to a timezone-aware UTC datetime."""
    return datetime.fromtimestamp(float(epoch), tz=UTC)


# ---------------------------------------------------------------------------
# Abstract Base Class
# ---------------------------------------------------------------------------


class C2Bridge(abc.ABC):
    """Abstract base class for C2 framework bridges.

    Subclasses must implement every ``async`` abstract method.  The base
    class provides connection-state bookkeeping, retry helpers, and
    structured logging.

    Parameters
    ----------
    framework_type:
        The :class:`C2FrameworkType` this bridge targets.
    max_retries:
        How many times to retry failed RPC/API calls before raising.
    retry_delay:
        Base delay between retries in seconds (exponential back-off).
    timeout:
        Default timeout for individual operations in seconds.
    """

    # -- Class-level defaults -----------------------------------------------

    FRAMEWORK_TYPE: C2FrameworkType = C2FrameworkType.CUSTOM

    def __init__(
        self,
        *,
        framework_type: C2FrameworkType | None = None,
        max_retries: int = 3,
        retry_delay: float = 1.0,
        timeout: float = 30.0,
    ) -> None:
        self._framework_type = framework_type or self.FRAMEWORK_TYPE
        self._max_retries = max_retries
        self._retry_delay = retry_delay
        self._timeout = timeout

        # Mutable connection state
        self._connected: bool = False
        self._endpoint: str = ""
        self._framework_version: str = ""
        self._last_check: datetime = _utcnow()
        self._last_error: str = ""

        self._logger = logging.getLogger(
            f"winxploit.integrations.c2.{self._framework_type.value}"
        )

    # -- Properties ---------------------------------------------------------

    @property
    def connected(self) -> bool:
        """``True`` while a live, authenticated link to the C2 exists."""
        return self._connected

    @property
    def framework_type(self) -> C2FrameworkType:
        """The :class:`C2FrameworkType` this bridge targets."""
        return self._framework_type

    # -- Abstract interface -------------------------------------------------

    @abc.abstractmethod
    async def connect(self) -> bool:
        """Establish a connection and authenticate with the C2 framework.

        Returns
        -------
        bool
            ``True`` if the connection was established successfully.

        Raises
        ------
        C2ConnectionError
            If the remote endpoint is unreachable.
        C2AuthenticationError
            If the supplied credentials are rejected.
        """

    @abc.abstractmethod
    async def disconnect(self) -> bool:
        """Gracefully tear down the connection to the C2 framework.

        Returns
        -------
        bool
            ``True`` if the connection was closed cleanly.
        """

    @abc.abstractmethod
    async def list_sessions(self) -> list[C2Session]:
        """Enumerate all active sessions known to the C2 framework.

        Returns
        -------
        list[C2Session]
            Snapshot of every session. May include dead sessions.

        Raises
        ------
        C2ConnectionError
            If the bridge is not connected.
        """

    @abc.abstractmethod
    async def import_session(self, session_id: str) -> WinxploitSessionInfo:
        """Import a C2 session into Winxploit.

        Parameters
        ----------
        session_id:
            The C2-native session identifier.

        Returns
        -------
        WinxploitSessionInfo
            Lightweight descriptor suitable for handing to
            :class:`~winxploit.session.SessionManager`.

        Raises
        ------
        C2SessionNotFoundError
            If *session_id* does not refer to a known session.
        """

    @abc.abstractmethod
    async def export_session(
        self, winxploit_session: WinxploitSessionInfo
    ) -> str:
        """Export a Winxploit session into the C2 framework.

        Parameters
        ----------
        winxploit_session:
            The Winxploit session descriptor to export.

        Returns
        -------
        str
            The C2-native session identifier assigned by the framework.
        """

    @abc.abstractmethod
    async def execute_command(
        self, session_id: str, command: str, *, timeout: float | None = None
    ) -> CommandResult:
        """Run a command on an implant via the C2 framework.

        Parameters
        ----------
        session_id:
            The C2-native session identifier.
        command:
            The shell command to execute.
        timeout:
            Per-command timeout override in seconds.

        Returns
        -------
        CommandResult
        """

    # -- Concrete helpers ---------------------------------------------------

    def get_status(self) -> ConnectionStatus:
        """Return a snapshot of the bridge's connection health.

        This method is synchronous and uses cached state.
        """
        return ConnectionStatus(
            connected=self._connected,
            framework=self._framework_type.value,
            version=self._framework_version,
            endpoint=self._endpoint,
            last_check=self._last_check,
            error=self._last_error,
        )

    def get_framework_info(self) -> dict[str, Any]:
        """Return descriptive metadata about the targeted C2 framework.

        Returns
        -------
        dict
            Keys: ``name``, ``type``, ``version``, ``endpoint``,
            ``connected``.
        """
        return {
            "name": self._framework_type.value,
            "type": self._framework_type,
            "version": self._framework_version,
            "endpoint": self._endpoint,
            "connected": self._connected,
        }

    async def _retry(self, coro_factory, *, description: str = "operation"):
        """Execute *coro_factory()* with exponential back-off retries.

        Parameters
        ----------
        coro_factory:
            A zero-argument callable that returns an awaitable.
        description:
            Human-readable label for log messages.

        Returns
        -------
        Any
            The return value of the awaited coroutine on the first
            successful attempt.

        Raises
        ------
        C2BridgeError
            Re-raises the last exception after all retries are exhausted.
        """
        import asyncio

        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            try:
                return await coro_factory()
            except C2BridgeError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                delay = self._retry_delay * (2 ** (attempt - 1))
                self._logger.warning(
                    "%s failed (attempt %d/%d): %s -- retrying in %.1fs",
                    description,
                    attempt,
                    self._max_retries,
                    exc,
                    delay,
                )
                await asyncio.sleep(delay)

        msg = f"{description} failed after {self._max_retries} retries"
        if last_exc is not None:
            msg = f"{msg}: {last_exc}"
        raise C2BridgeError(msg)

    def _require_connection(self) -> None:
        """Raise :class:`C2ConnectionError` if the bridge is disconnected."""
        if not self._connected:
            raise C2ConnectionError(
                f"Not connected to {self._framework_type.value}. "
                f"Call connect() first."
            )

    def __repr__(self) -> str:  # pragma: no cover
        status = "connected" if self._connected else "disconnected"
        return (
            f"<{type(self).__name__} "
            f"framework={self._framework_type.value!r} "
            f"endpoint={self._endpoint!r} "
            f"status={status}>"
        )
