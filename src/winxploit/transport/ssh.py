"""
winxploit.transport.ssh - SSH transport (paramiko)
==================================================

Concrete transport implementation using **paramiko** for SSH connections.
Primarily targets Windows hosts running OpenSSH for Windows, but works
equally well against any SSH server.

Supports password and key-based authentication, SFTP file transfer,
interactive shell sessions, and local/remote port forwarding.

Default port: **22**.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import logging
import os
import socket
import threading
import time
from typing import Any

from winxploit.transport.base import (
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
    TransportProtocol,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Conditional paramiko import
# ---------------------------------------------------------------------------

try:
    import paramiko
    from paramiko import (
        AuthenticationException,
        SSHException,
    )
    from paramiko import (
        Transport as ParamikoTransport,
    )

    _HAS_PARAMIKO = True
except ImportError:
    _HAS_PARAMIKO = False

    class AuthenticationException(Exception):  # type: ignore[no-redef]
        pass

    class SSHException(Exception):  # type: ignore[no-redef]
        pass


def _require_paramiko() -> None:
    if not _HAS_PARAMIKO:
        raise ImportError(
            "The 'paramiko' library is required for the SSH transport.  "
            "Install it with:  pip install paramiko"
        )


# ---------------------------------------------------------------------------
# Port-forwarding handler
# ---------------------------------------------------------------------------

class _ForwardServer(threading.Thread):
    """Background thread that accepts connections on a local socket and
    forwards them through an SSH channel to a remote endpoint.
    """

    daemon = True

    def __init__(
        self,
        ssh_transport: ParamikoTransport,
        local_bind: tuple[str, int],
        remote_host: str,
        remote_port: int,
    ) -> None:
        super().__init__(name=f"ssh-fwd-{local_bind[0]}:{local_bind[1]}")
        self._ssh_transport = ssh_transport
        self._local_bind = local_bind
        self._remote_host = remote_host
        self._remote_port = remote_port
        self._server_socket: socket.socket | None = None
        self._running = False

    def run(self) -> None:
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind(self._local_bind)
        self._server_socket.listen(5)
        self._server_socket.settimeout(1.0)
        self._running = True

        logger.info(
            "SSH port-forward listening on %s:%d -> %s:%d",
            *self._local_bind,
            self._remote_host,
            self._remote_port,
        )

        while self._running:
            try:
                client_sock, addr = self._server_socket.accept()
            except builtins.TimeoutError:
                continue
            except OSError:
                break

            try:
                chan = self._ssh_transport.open_channel(
                    "direct-tcpip",
                    (self._remote_host, self._remote_port),
                    addr,
                )
            except Exception as exc:
                logger.warning("SSH forward channel open failed: %s", exc)
                client_sock.close()
                continue

            if chan is None:
                client_sock.close()
                continue

            # Spawn a bi-directional relay thread.
            relay = threading.Thread(
                target=self._relay,
                args=(client_sock, chan),
                daemon=True,
            )
            relay.start()

    def stop(self) -> None:
        self._running = False
        if self._server_socket is not None:
            with contextlib.suppress(Exception):
                self._server_socket.close()

    @staticmethod
    def _relay(sock: socket.socket, chan: Any) -> None:
        """Bi-directional byte relay between *sock* and *chan*."""
        try:
            while True:
                import select

                r, _, _ = select.select([sock, chan], [], [], 1.0)
                if sock in r:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chan.sendall(data)
                if chan in r:
                    data = chan.recv(4096)
                    if not data:
                        break
                    sock.sendall(data)
        except Exception:
            pass
        finally:
            chan.close()
            sock.close()


# ---------------------------------------------------------------------------
# SSH Transport
# ---------------------------------------------------------------------------

class SshTransport(BaseTransport):
    """SSH transport backed by **paramiko**.

    Provides command execution, SFTP file transfer, an interactive shell
    mode, and local port forwarding.
    """

    protocol: TransportProtocol = TransportProtocol.SSH

    capabilities: frozenset[TransportCapability] = frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
        TransportCapability.INTERACTIVE_SHELL,
        TransportCapability.PORT_FORWARD,
    })

    def __init__(self) -> None:
        _require_paramiko()
        super().__init__()

        self._client: paramiko.SSHClient | None = None
        self._sftp: paramiko.SFTPClient | None = None
        self._forwards: list[_ForwardServer] = []

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        self._config = config
        self._credential = credential

        loop = asyncio.get_running_loop()

        try:
            await loop.run_in_executor(
                None,
                self._connect_sync,
                config,
                credential,
            )
            self._connected = True
            logger.info(
                "SSH connection established to %s:%d as %s",
                config.host,
                config.port or 22,
                credential.display_name,
            )
            return True

        except AuthenticationException as exc:
            self._connected = False
            raise AuthenticationError(
                f"SSH authentication failed for {credential.display_name}@{config.host}: {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc
        except SSHException as exc:
            self._connected = False
            raise ConnectionError(
                f"SSH error connecting to {config.host}: {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc
        except OSError as exc:
            self._connected = False
            raise ConnectionError(
                f"SSH connection to {config.host}:{config.port or 22} failed: {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc

    async def disconnect(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._disconnect_sync)
        self._connected = False
        logger.info("SSH connection closed.")

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* on the remote host over SSH."""
        self._ensure_connected()
        assert self._client is not None

        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            stdout, stderr, rc = await asyncio.wait_for(
                loop.run_in_executor(None, self._exec_sync, command, timeout),
                timeout=timeout + 5,  # extra margin for executor overhead
            )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"SSH command timed out after {timeout}s: {command!r}",
                protocol=TransportProtocol.SSH,
            ) from exc
        except SSHException as exc:
            raise CommandExecutionError(
                f"SSH command execution failed: {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc
        except Exception as exc:
            raise CommandExecutionError(
                f"SSH command execution failed: {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=stdout,
            stderr=stderr,
            return_code=rc,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.SSH,
        )

    # ------------------------------------------------------------------
    # File transfer (SFTP)
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        self._ensure_connected()

        if not os.path.isfile(local_path):
            raise FileTransferError(
                f"Local file not found: {local_path}",
                protocol=TransportProtocol.SSH,
            )

        loop = asyncio.get_running_loop()

        try:
            sftp = self._get_sftp()
            await loop.run_in_executor(None, sftp.put, local_path, remote_path)
            logger.info("SFTP uploaded %s -> %s", local_path, remote_path)
            return True
        except Exception as exc:
            raise FileTransferError(
                f"SFTP upload failed ({local_path} -> {remote_path}): {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc

    async def download(self, remote_path: str, local_path: str) -> bool:
        self._ensure_connected()

        loop = asyncio.get_running_loop()

        try:
            os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
            sftp = self._get_sftp()
            await loop.run_in_executor(None, sftp.get, remote_path, local_path)
            logger.info("SFTP downloaded %s -> %s", remote_path, local_path)
            return True
        except Exception as exc:
            raise FileTransferError(
                f"SFTP download failed ({remote_path} -> {local_path}): {exc}",
                protocol=TransportProtocol.SSH,
            ) from exc

    # ------------------------------------------------------------------
    # Interactive shell
    # ------------------------------------------------------------------

    async def interactive_shell(self) -> None:
        """Drop into an interactive SSH shell.

        Blocks until the user exits (e.g. ``exit`` or Ctrl-D).  Stdin/
        stdout are connected directly to the SSH channel.
        """
        self._ensure_connected()
        assert self._client is not None

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._interactive_sync)

    # ------------------------------------------------------------------
    # Port forwarding
    # ------------------------------------------------------------------

    async def forward_local(
        self,
        local_host: str,
        local_port: int,
        remote_host: str,
        remote_port: int,
    ) -> _ForwardServer:
        """Set up a local-to-remote TCP port forward.

        Returns the :class:`_ForwardServer` thread so the caller can
        ``stop()`` it later.
        """
        self._ensure_connected()
        assert self._client is not None

        transport = self._client.get_transport()
        if transport is None:
            raise ConnectionError(
                "SSH transport layer is unavailable.",
                protocol=TransportProtocol.SSH,
            )

        server = _ForwardServer(
            transport,
            (local_host, local_port),
            remote_host,
            remote_port,
        )
        server.start()
        self._forwards.append(server)

        logger.info(
            "Local forward %s:%d -> %s:%d started.",
            local_host, local_port, remote_host, remote_port,
        )
        return server

    # ------------------------------------------------------------------
    # Liveness
    # ------------------------------------------------------------------

    async def is_alive(self) -> bool:
        if not self._connected or self._client is None:
            return False
        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            self._connected = False
            return False
        return True

    # ==================================================================
    # Private / synchronous helpers
    # ==================================================================

    def _connect_sync(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> None:
        host = config.host
        port = config.port or 22

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs: dict[str, Any] = {
            "hostname": host,
            "port": port,
            "username": credential.username,
            "timeout": config.timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }

        method = credential.auth_method

        if method == AuthMethod.SSH_KEY:
            # Load the private key.
            key_path = credential.ssh_key
            passphrase = credential.ssh_key_passphrase or None
            pkey = self._load_private_key(key_path, passphrase)
            connect_kwargs["pkey"] = pkey
        else:
            connect_kwargs["password"] = credential.password

        client.connect(**connect_kwargs)
        self._client = client

    def _disconnect_sync(self) -> None:
        # Stop all port-forward servers.
        for fwd in self._forwards:
            fwd.stop()
        self._forwards.clear()

        if self._sftp is not None:
            with contextlib.suppress(Exception):
                self._sftp.close()
            self._sftp = None

        if self._client is not None:
            with contextlib.suppress(Exception):
                self._client.close()
            self._client = None

    def _exec_sync(self, command: str, timeout: int) -> tuple[str, str, int]:
        """Synchronously execute *command* and return (stdout, stderr, rc)."""
        assert self._client is not None

        stdin, stdout_ch, stderr_ch = self._client.exec_command(
            command, timeout=timeout,
        )
        stdin.close()

        stdout_data = stdout_ch.read().decode("utf-8", errors="replace").strip()
        stderr_data = stderr_ch.read().decode("utf-8", errors="replace").strip()
        rc = stdout_ch.channel.recv_exit_status()

        return stdout_data, stderr_data, rc

    def _get_sftp(self) -> paramiko.SFTPClient:
        """Return (and lazily create) the SFTP session."""
        if self._sftp is not None:
            return self._sftp

        assert self._client is not None
        self._sftp = self._client.open_sftp()
        return self._sftp

    def _interactive_sync(self) -> None:
        """Run an interactive shell session (blocks the thread)."""
        assert self._client is not None

        chan = self._client.invoke_shell()
        chan.settimeout(0.0)

        import selectors
        import sys

        sel = selectors.DefaultSelector()
        sel.register(chan, selectors.EVENT_READ)
        sel.register(sys.stdin, selectors.EVENT_READ)

        try:
            while True:
                events = sel.select(timeout=0.5)
                for key, _ in events:
                    if key.fileobj is chan:
                        try:
                            data = chan.recv(4096)
                        except Exception:
                            return
                        if not data:
                            return
                        sys.stdout.write(data.decode("utf-8", errors="replace"))
                        sys.stdout.flush()
                    elif key.fileobj is sys.stdin:
                        line = sys.stdin.readline()
                        if not line:
                            return
                        chan.sendall(line.encode("utf-8"))

                if chan.closed:
                    break
        finally:
            sel.close()
            chan.close()

    @staticmethod
    def _load_private_key(
        path: str,
        passphrase: str | None,
    ) -> paramiko.PKey:
        """Try loading *path* as RSA, Ed25519, ECDSA, or DSA key."""
        key_classes = [
            paramiko.RSAKey,
            paramiko.Ed25519Key,
            paramiko.ECDSAKey,
            paramiko.DSSKey,
        ]
        last_exc: Exception | None = None

        for cls in key_classes:
            try:
                return cls.from_private_key_file(path, password=passphrase)
            except Exception as exc:
                last_exc = exc

        raise SSHException(
            f"Unable to load private key from {path}: {last_exc}"
        )

    # ------------------------------------------------------------------
    # Guards
    # ------------------------------------------------------------------

    def _ensure_connected(self) -> None:
        if not self._connected or self._client is None:
            raise ConnectionError(
                "SSH transport is not connected.  Call connect() first.",
                protocol=TransportProtocol.SSH,
            )
