"""
winxploit.transport.base - Abstract transport layer
====================================================

Defines the protocol-agnostic interface that every concrete transport
(SMB, WinRM, WMI, DCOM, MSSQL, SSH, RDP) must implement.  Also provides
the shared data-classes used across the transport subsystem.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class TransportProtocol(Enum):
    """Supported network transport protocols."""

    SMB = "smb"
    WINRM = "winrm"
    PSRP = "psrp"
    WMI = "wmi"
    DCOM = "dcom"
    MSSQL = "mssql"
    SSH = "ssh"
    RDP = "rdp"


class AuthMethod(Enum):
    """Authentication methods accepted by transports."""

    PASSWORD = "password"
    NTLM_HASH = "ntlm_hash"
    KERBEROS = "kerberos"
    AES_KEY = "aes_key"
    CERTIFICATE = "certificate"
    SSH_KEY = "ssh_key"


# ---------------------------------------------------------------------------
# Data-classes
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class CommandResult:
    """Encapsulates the outcome of a remote command execution."""

    stdout: str = ""
    stderr: str = ""
    return_code: int = -1
    execution_time: float = 0.0
    transport_protocol: TransportProtocol | None = None
    timestamp: float = field(default_factory=time.time)

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def success(self) -> bool:
        """Return ``True`` when the remote process exited with code 0."""
        return self.return_code == 0

    @property
    def output(self) -> str:
        """Return combined stdout + stderr (useful for quick inspection)."""
        parts: list[str] = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr)
        return "\n".join(parts)

    def __str__(self) -> str:
        return (
            f"CommandResult(rc={self.return_code}, "
            f"time={self.execution_time:.3f}s, "
            f"stdout={len(self.stdout)} bytes, "
            f"stderr={len(self.stderr)} bytes)"
        )


@dataclass(slots=True)
class Credential:
    """Minimal credential container consumed by transports.

    This is intentionally a simple value-object so that the transport layer
    does *not* depend on the full credential-store module.  The session
    manager maps the richer credential-store entries to this DTO before
    handing them to a transport.
    """

    username: str = ""
    password: str = ""
    domain: str = ""
    ntlm_hash: str = ""          # LM:NT  or just the NT hash
    aes_key: str = ""            # Kerberos AES-256 key (hex)
    kerberos_ticket: str = ""    # Path to a .ccache file
    ssh_key: str = ""            # Path to a PEM / OpenSSH private key
    ssh_key_passphrase: str = ""
    certificate: str = ""        # Path to PFX / PEM client cert
    certificate_key: str = ""    # Path to PEM private key (if separate)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @property
    def auth_method(self) -> AuthMethod:
        """Infer the best authentication method from populated fields."""
        if self.kerberos_ticket or self.aes_key:
            return AuthMethod.KERBEROS
        if self.ntlm_hash:
            return AuthMethod.NTLM_HASH
        if self.ssh_key:
            return AuthMethod.SSH_KEY
        if self.certificate:
            return AuthMethod.CERTIFICATE
        return AuthMethod.PASSWORD

    @property
    def display_name(self) -> str:
        """Human-readable representation (domain\\user or just user)."""
        if self.domain:
            return f"{self.domain}\\{self.username}"
        return self.username


@dataclass(slots=True)
class TransportConfig:
    """Connection parameters shared across all transports."""

    host: str = ""
    port: int | None = None      # ``None`` -> use the protocol default
    timeout: int = 30            # seconds
    retries: int = 3
    retry_delay: float = 2.0     # seconds between retries
    proxy: str | None = None     # socks5://host:port
    ssl: bool = False            # prefer TLS/SSL where supported
    ssl_verify: bool = True      # validate server certificate
    extra: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Default port map  (TransportProtocol -> default TCP port)
# ---------------------------------------------------------------------------

DEFAULT_PORTS: dict[TransportProtocol, int] = {
    TransportProtocol.SMB: 445,
    TransportProtocol.WINRM: 5985,
    TransportProtocol.PSRP: 5985,
    TransportProtocol.WMI: 135,
    TransportProtocol.DCOM: 135,
    TransportProtocol.MSSQL: 1433,
    TransportProtocol.SSH: 22,
    TransportProtocol.RDP: 3389,
}


def default_port_for(proto: TransportProtocol) -> int:
    """Return the conventional default port for *proto*."""
    return DEFAULT_PORTS[proto]


# ---------------------------------------------------------------------------
# Transport capability flags
# ---------------------------------------------------------------------------

class TransportCapability(Enum):
    """Discrete capabilities a transport may or may not support."""

    EXECUTE_CMD = "execute_cmd"
    EXECUTE_PS = "execute_ps"
    FILE_UPLOAD = "file_upload"
    FILE_DOWNLOAD = "file_download"
    INTERACTIVE_SHELL = "interactive_shell"
    PORT_FORWARD = "port_forward"
    SHARE_ENUM = "share_enum"


class TransportState(Enum):
    """Connection lifecycle state for resilient transports.

    State machine::

        DISCONNECTED -> CONNECTING -> CONNECTED
        CONNECTED -> RECONNECTING -> CONNECTED
        CONNECTED -> DEAD
        RECONNECTING -> DEAD
    """

    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    RECONNECTING = "reconnecting"
    DEAD = "dead"


# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------

class TransportError(Exception):
    """Base exception for every transport-layer failure."""

    def __init__(self, message: str, *, protocol: TransportProtocol | None = None) -> None:
        self.protocol = protocol
        super().__init__(message)


class ConnectionError(TransportError):  # noqa: A001  (shadows builtin on purpose)
    """Raised when a connection cannot be established or is lost."""


class AuthenticationError(TransportError):
    """Raised when authentication is rejected by the remote host."""


class CommandExecutionError(TransportError):
    """Raised when a remote command fails in a transport-specific way."""


class FileTransferError(TransportError):
    """Raised on upload / download failures."""


class TimeoutError(TransportError):  # noqa: A001
    """Raised when an operation exceeds the configured timeout."""


class CircuitOpenError(TransportError):
    """Raised when the circuit breaker is OPEN and rejecting calls.

    This fast-fails to prevent hammering a target that is clearly
    unreachable (firewalled, rebooting, or dead), and avoids burning
    credentials against account lockout policies.
    """


# ---------------------------------------------------------------------------
# Abstract base transport
# ---------------------------------------------------------------------------

class BaseTransport(ABC):
    """Protocol-agnostic interface for remote Windows interaction.

    Every concrete transport (SMB, WinRM, WMI, ...) inherits from this
    class and implements its abstract methods.  The session manager and
    modules programme against this interface exclusively.

    Lifecycle::

        transport = SmbTransport()
        ok = await transport.connect(config, credential)
        result = await transport.execute("whoami")
        await transport.disconnect()
    """

    # Subclasses MUST set this to the appropriate enum member.
    protocol: TransportProtocol

    # Concrete capabilities advertised by this transport.
    capabilities: frozenset[TransportCapability] = frozenset()

    def __init__(self) -> None:
        self._connected: bool = False
        self._config: TransportConfig | None = None
        self._credential: Credential | None = None

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def connected(self) -> bool:
        """Return ``True`` when an active connection is held."""
        return self._connected

    @property
    def config(self) -> TransportConfig | None:
        """Return the configuration used for the current connection."""
        return self._config

    # ------------------------------------------------------------------
    # Abstract interface
    # ------------------------------------------------------------------

    @abstractmethod
    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        """Establish a connection to the remote host.

        Parameters
        ----------
        config:
            Connection parameters (host, port, timeouts, ...).
        credential:
            Authentication material.

        Returns
        -------
        bool
            ``True`` if the connection was established successfully.

        Raises
        ------
        ConnectionError
            On network-level failures.
        AuthenticationError
            When the credential is rejected.
        """

    @abstractmethod
    async def disconnect(self) -> None:
        """Tear down the connection and release resources."""

    @abstractmethod
    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* on the remote host and return its output.

        Parameters
        ----------
        command:
            The shell command string.
        timeout:
            Per-command timeout in seconds.

        Raises
        ------
        CommandExecutionError
            On transport-level execution failures.
        TimeoutError
            When *timeout* is exceeded.
        """

    @abstractmethod
    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload a local file to the remote host.

        Returns ``True`` on success.

        Raises
        ------
        FileTransferError
            On transfer failures.
        """

    @abstractmethod
    async def download(self, remote_path: str, local_path: str) -> bool:
        """Download a remote file to the local filesystem.

        Returns ``True`` on success.

        Raises
        ------
        FileTransferError
            On transfer failures.
        """

    @abstractmethod
    async def is_alive(self) -> bool:
        """Return ``True`` when the underlying connection is still usable."""

    # ------------------------------------------------------------------
    # Convenience
    # ------------------------------------------------------------------

    async def execute_ps(self, script: str, *, timeout: int = 30) -> CommandResult:
        """Execute a PowerShell script/one-liner.

        The default implementation wraps *script* in
        ``powershell.exe -NoProfile -NonInteractive -EncodedCommand ...``.
        Transports that have native PowerShell support (e.g. WinRM) should
        override this with a more efficient implementation.
        """
        import base64

        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        return await self.execute(
            f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}",
            timeout=timeout,
        )

    def __repr__(self) -> str:
        host = self._config.host if self._config else "n/a"
        return (
            f"<{self.__class__.__name__} "
            f"protocol={self.protocol.value} "
            f"host={host} "
            f"connected={self._connected}>"
        )


# ---------------------------------------------------------------------------
# Exit-code marker helper
# ---------------------------------------------------------------------------

def parse_exit_code_marker(
    output: str, marker: str = "__WX_RC__"
) -> tuple[int | None, str]:
    """Scan *output* for the LAST ``{marker}<N>`` sentinel line.

    The SMB and WMI transports append a line of the form::

        __WX_RC__<exit_code>

    to the remote output file so the transport can distinguish a genuine
    success (exit code 0) from a failure without requiring a live Windows
    target for unit tests.

    The marker line **and** the single preceding newline are stripped from
    the returned stdout so callers see clean command output.

    Parameters
    ----------
    output:
        Raw text received from the remote output file.
    marker:
        Sentinel prefix; defaults to ``__WX_RC__``.

    Returns
    -------
    tuple[int | None, str]
        ``(code, cleaned_stdout)`` when the marker is found;
        ``(None, output)`` (unchanged) when it is absent — the caller
        should fall back to ``return_code=0`` to preserve backward
        compatibility.
    """
    pattern = re.compile(
        rf"(?:\r?\n)?{re.escape(marker)}(-?\d+)[ \t]*(?:\r?\n|$)"
    )
    matches = list(pattern.finditer(output))
    if not matches:
        return None, output
    last = matches[-1]
    code = int(last.group(1))
    cleaned = output[: last.start()] + output[last.end() :]
    return code, cleaned
