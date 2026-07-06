"""
winxploit.transport.winrm - WinRM transport (pypsrp)
=====================================================

Concrete transport implementation using the ``pypsrp`` library for
Windows Remote Management (WS-Management) connections with full
PowerShell Remoting Protocol (PSRP) support.

Supports password, NTLM-hash, Kerberos, and certificate authentication.
Both HTTP (TCP 5985) and HTTPS (TCP 5986) endpoints are handled, with a
toggle for SSL certificate validation.

Uses ``pypsrp`` for true PSRP (PowerShell runspace) access, which is
compatible with endpoints that only allow PowerShell remoting (no cmd.exe).
Falls back to ``pywinrm`` for cmd.exe shell access when available.

File upload and download are performed via PowerShell Base64
encoding/decoding, as WinRM does not natively carry file streams.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import base64
import builtins
import logging
import math
import os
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
# Conditional imports
# ---------------------------------------------------------------------------

try:
    from pypsrp.client import Client as PSRPClient

    _HAS_PSRP = True
except ImportError:
    _HAS_PSRP = False

try:
    import winrm
    from winrm.exceptions import (
        InvalidCredentialsError,
        WinRMOperationTimeoutError,
        WinRMTransportError,
    )

    _HAS_WINRM = True
except ImportError:
    _HAS_WINRM = False

    class WinRMTransportError(Exception):  # type: ignore[no-redef]
        pass

    class WinRMOperationTimeoutError(Exception):  # type: ignore[no-redef]
        pass

    class InvalidCredentialsError(Exception):  # type: ignore[no-redef]
        pass


def _require_winrm() -> None:
    if not _HAS_PSRP and not _HAS_WINRM:
        raise ImportError(
            "Either 'pypsrp' or 'pywinrm' is required for the WinRM transport.  "
            "Install with:  pip install pypsrp  (recommended)"
        )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_UPLOAD_CHUNK_SIZE: int = 28000  # ~28 KB per chunk to stay under WinRM limits


# ---------------------------------------------------------------------------
# WinRM Transport
# ---------------------------------------------------------------------------

class WinrmTransport(BaseTransport):
    """WinRM transport backed by ``pypsrp`` (preferred) or ``pywinrm``.

    Uses true PSRP (PowerShell Remoting Protocol) via pypsrp for maximum
    compatibility with WinRM endpoints, including those that only allow
    PowerShell remoting (no cmd.exe shell access).

    Supports both ``cmd`` and ``PowerShell`` execution modes.  File
    transfers are accomplished by splitting the payload into Base64-encoded
    chunks and reassembling on the target with PowerShell.
    """

    protocol: TransportProtocol = TransportProtocol.WINRM

    capabilities: frozenset[TransportCapability] = frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    })

    def __init__(self) -> None:
        _require_winrm()
        super().__init__()

        self._psrp_client: Any | None = None  # pypsrp.client.Client
        self._winrm_session: Any | None = None  # winrm.Session (fallback)
        self._use_psrp: bool = _HAS_PSRP
        self._hostname: str = ""

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        """Create a WinRM session to the remote host.

        Tries pypsrp (PSRP) first for maximum compatibility, then falls
        back to pywinrm if pypsrp is not available.
        """
        self._config = config
        self._credential = credential

        loop = asyncio.get_running_loop()

        if _HAS_PSRP:
            try:
                return await self._connect_psrp(config, credential, loop)
            except Exception as exc:
                logger.debug("PSRP connection failed: %s", exc)
                if not _HAS_WINRM:
                    raise
                logger.info("Falling back to pywinrm...")

        if _HAS_WINRM:
            return await self._connect_pywinrm(config, credential, loop)

        raise ConnectionError(
            "No WinRM library available.",
            protocol=TransportProtocol.WINRM,
        )

    async def _connect_psrp(
        self,
        config: TransportConfig,
        credential: Credential,
        loop: asyncio.AbstractEventLoop,
    ) -> bool:
        """Connect using pypsrp (true PSRP)."""
        try:
            client = self._create_psrp_client(config, credential)

            # Validate by running a trivial PS command via PSRP.
            output, _streams, had_errors = await loop.run_in_executor(
                None,
                client.execute_ps,
                "$env:COMPUTERNAME",
            )

            if had_errors and not output.strip():
                raise ConnectionError(
                    "PSRP session probe returned errors without output.",
                    protocol=TransportProtocol.WINRM,
                )

            self._psrp_client = client
            self._use_psrp = True
            self._connected = True
            self._hostname = output.strip()
            logger.info(
                "WinRM/PSRP session established to %s (%s) as %s",
                config.host,
                self._hostname,
                credential.display_name,
            )
            return True

        except ConnectionError:
            self._connected = False
            raise
        except Exception as exc:
            self._connected = False
            err_str = str(exc).lower()
            if "401" in err_str or "unauthorized" in err_str:
                raise AuthenticationError(
                    f"WinRM authentication failed for "
                    f"{credential.display_name}@{config.host}: {exc}",
                    protocol=TransportProtocol.WINRM,
                ) from exc
            raise ConnectionError(
                f"WinRM connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

    async def _connect_pywinrm(
        self,
        config: TransportConfig,
        credential: Credential,
        loop: asyncio.AbstractEventLoop,
    ) -> bool:
        """Connect using pywinrm (cmd.exe shell fallback)."""
        try:
            session = await loop.run_in_executor(
                None,
                self._create_pywinrm_session,
                config,
                credential,
            )
            result = await loop.run_in_executor(
                None,
                session.run_cmd,
                "hostname",
            )
            if result.status_code != 0 and not result.std_out.strip():
                raise ConnectionError(
                    "WinRM session probe returned non-zero without output.",
                    protocol=TransportProtocol.WINRM,
                )

            self._winrm_session = session
            self._use_psrp = False
            self._connected = True
            self._hostname = result.std_out.decode("utf-8", errors="replace").strip()
            logger.info(
                "WinRM/pywinrm session established to %s (%s) as %s",
                config.host,
                self._hostname,
                credential.display_name,
            )
            return True

        except InvalidCredentialsError as exc:
            self._connected = False
            raise AuthenticationError(
                f"WinRM authentication failed for {credential.display_name}@{config.host}: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except (WinRMTransportError, OSError) as exc:
            self._connected = False
            err_lower = str(exc).lower()
            if "unauthorized" in err_lower or "401" in err_lower:
                raise AuthenticationError(
                    f"WinRM authentication failed (HTTP 401) for "
                    f"{credential.display_name}@{config.host}: {exc}",
                    protocol=TransportProtocol.WINRM,
                ) from exc
            raise ConnectionError(
                f"WinRM connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except ConnectionError:
            self._connected = False
            raise
        except Exception as exc:
            self._connected = False
            raise ConnectionError(
                f"WinRM connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

    async def disconnect(self) -> None:
        """Discard the WinRM session."""
        self._psrp_client = None
        self._winrm_session = None
        self._connected = False
        logger.info("WinRM session closed.")

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* over WinRM.

        Uses cmd.exe via pypsrp (WinRS) when available, falling back to
        wrapping in PowerShell if cmd.exe access is denied.
        """
        self._ensure_connected()
        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            if self._use_psrp and self._psrp_client is not None:
                # pypsrp: try cmd first, fall back to PS wrapper
                try:
                    stdout, stderr, rc = await asyncio.wait_for(
                        loop.run_in_executor(
                            None, self._psrp_client.execute_cmd, command,
                        ),
                        timeout=timeout,
                    )
                except Exception:
                    # cmd.exe might be blocked; wrap in PowerShell
                    ps_cmd = f"cmd /c '{command}'"
                    output, streams, had_errors = await asyncio.wait_for(
                        loop.run_in_executor(
                            None, self._psrp_client.execute_ps, ps_cmd,
                        ),
                        timeout=timeout,
                    )
                    stdout = output
                    stderr = str(streams.error) if hasattr(streams, 'error') and streams.error else ""
                    rc = 1 if had_errors else 0
            elif self._winrm_session is not None:
                resp = await asyncio.wait_for(
                    loop.run_in_executor(None, self._winrm_session.run_cmd, command),
                    timeout=timeout,
                )
                stdout = resp.std_out.decode("utf-8", errors="replace").strip()
                stderr = resp.std_err.decode("utf-8", errors="replace").strip()
                rc = resp.status_code
            else:
                raise CommandExecutionError(
                    "No WinRM session available.",
                    protocol=TransportProtocol.WINRM,
                )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"WinRM command timed out after {timeout}s: {command!r}",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except (TimeoutError, CommandExecutionError):
            raise
        except Exception as exc:
            raise CommandExecutionError(
                f"WinRM command execution failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=stdout.strip() if isinstance(stdout, str) else stdout.decode("utf-8", errors="replace").strip() if stdout else "",
            stderr=stderr.strip() if isinstance(stderr, str) else stderr.decode("utf-8", errors="replace").strip() if stderr else "",
            return_code=rc,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.WINRM,
        )

    async def execute_ps(self, script: str, *, timeout: int = 30) -> CommandResult:
        """Execute a PowerShell script over WinRM via PSRP."""
        self._ensure_connected()
        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            if self._use_psrp and self._psrp_client is not None:
                output, streams, had_errors = await asyncio.wait_for(
                    loop.run_in_executor(None, self._psrp_client.execute_ps, script),
                    timeout=timeout,
                )
                stdout = output
                stderr = ""
                if streams and hasattr(streams, 'error') and streams.error:
                    stderr = "\n".join(str(e) for e in streams.error)
                rc = 1 if had_errors else 0
            elif self._winrm_session is not None:
                resp = await asyncio.wait_for(
                    loop.run_in_executor(None, self._winrm_session.run_ps, script),
                    timeout=timeout,
                )
                stdout = resp.std_out.decode("utf-8", errors="replace").strip()
                stderr = resp.std_err.decode("utf-8", errors="replace").strip()
                rc = resp.status_code
            else:
                raise CommandExecutionError(
                    "No WinRM session available.",
                    protocol=TransportProtocol.WINRM,
                )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"WinRM PS timed out after {timeout}s",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except (TimeoutError, CommandExecutionError):
            raise
        except Exception as exc:
            raise CommandExecutionError(
                f"WinRM PowerShell execution failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=stdout.strip() if isinstance(stdout, str) else stdout.decode("utf-8", errors="replace").strip() if stdout else "",
            stderr=stderr.strip() if isinstance(stderr, str) else stderr.decode("utf-8", errors="replace").strip() if stderr else "",
            return_code=rc,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.WINRM,
        )

    # ------------------------------------------------------------------
    # File transfer
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload *local_path* to *remote_path* via Base64 over PowerShell."""
        self._ensure_connected()

        if not os.path.isfile(local_path):
            raise FileTransferError(
                f"Local file not found: {local_path}",
                protocol=TransportProtocol.WINRM,
            )

        loop = asyncio.get_running_loop()
        file_size = os.path.getsize(local_path)

        with open(local_path, "rb") as fh:
            raw = fh.read()

        total_chunks = max(1, math.ceil(len(raw) / _UPLOAD_CHUNK_SIZE))

        for idx in range(total_chunks):
            offset = idx * _UPLOAD_CHUNK_SIZE
            chunk = raw[offset: offset + _UPLOAD_CHUNK_SIZE]
            b64_chunk = base64.b64encode(chunk).decode("ascii")

            full_script = (
                f'$Path = "{remote_path}"\n'
                f'$B64 = "{b64_chunk}"\n'
                f"$bytes = [System.Convert]::FromBase64String($B64)\n"
            )
            if idx == 0:
                full_script += "[IO.File]::WriteAllBytes($Path, $bytes)\n"
            else:
                full_script += (
                    "$stream = [IO.File]::Open($Path, [IO.FileMode]::Append)\n"
                    "$stream.Write($bytes, 0, $bytes.Length)\n"
                    "$stream.Close()\n"
                )

            try:
                result = await self.execute_ps(full_script, timeout=60)
                if result.return_code != 0 and result.stderr:
                    raise FileTransferError(
                        f"Upload chunk {idx + 1}/{total_chunks} failed: {result.stderr}",
                        protocol=TransportProtocol.WINRM,
                    )
            except FileTransferError:
                raise
            except Exception as exc:
                raise FileTransferError(
                    f"Upload to {remote_path} failed at chunk {idx + 1}: {exc}",
                    protocol=TransportProtocol.WINRM,
                ) from exc

        logger.info(
            "Uploaded %s -> %s (%d bytes, %d chunks)",
            local_path,
            remote_path,
            file_size,
            total_chunks,
        )
        return True

    async def download(self, remote_path: str, local_path: str) -> bool:
        """Download *remote_path* to *local_path* via Base64 over PowerShell."""
        self._ensure_connected()

        ps_script = (
            f'$bytes = [IO.File]::ReadAllBytes("{remote_path}")\n'
            f"[System.Convert]::ToBase64String($bytes)\n"
        )

        try:
            result = await self.execute_ps(ps_script, timeout=120)
        except Exception as exc:
            raise FileTransferError(
                f"Download of {remote_path} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        if result.return_code != 0 and result.stderr:
            raise FileTransferError(
                f"Download PS script error: {result.stderr}",
                protocol=TransportProtocol.WINRM,
            )

        b64_data = result.stdout.strip()
        if not b64_data:
            raise FileTransferError(
                f"Download returned empty data for {remote_path}.",
                protocol=TransportProtocol.WINRM,
            )

        try:
            raw = base64.b64decode(b64_data)
        except Exception as exc:
            raise FileTransferError(
                f"Base64 decode failed for {remote_path}: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
        with open(local_path, "wb") as fh:
            fh.write(raw)

        logger.info("Downloaded %s -> %s (%d bytes)", remote_path, local_path, len(raw))
        return True

    # ------------------------------------------------------------------
    # Liveness
    # ------------------------------------------------------------------

    async def is_alive(self) -> bool:
        """Probe the WinRM endpoint with a lightweight command."""
        if not self._connected:
            return False
        try:
            result = await self.execute_ps("$true", timeout=10)
            return result.return_code == 0
        except Exception:
            self._connected = False
            return False

    # ==================================================================
    # Private helpers
    # ==================================================================

    @staticmethod
    def _create_psrp_client(
        config: TransportConfig,
        credential: Credential,
    ) -> PSRPClient:
        """Build a ``pypsrp.client.Client`` with the appropriate auth."""
        host = config.host
        port = config.port
        use_ssl = config.ssl

        if port is None:
            port = 5986 if use_ssl else 5985

        method = credential.auth_method

        username = credential.username
        if credential.domain:
            username = f"{credential.domain}\\{credential.username}"

        # Determine auth mechanism.
        if method == AuthMethod.KERBEROS:
            auth = "kerberos"
        elif method == AuthMethod.NTLM_HASH:
            auth = "ntlm"
        else:
            auth = "ntlm"

        # Build client kwargs.
        kwargs: dict[str, Any] = {
            "server": host,
            "port": port,
            "username": username,
            "password": credential.password,
            "ssl": use_ssl,
            "auth": auth,
            "cert_validation": config.ssl_verify,
            "connection_timeout": config.timeout,
            "read_timeout": config.timeout + 10,
        }

        # For NTLM hash pass-the-hash, use the hash as the password.
        if method == AuthMethod.NTLM_HASH:
            lm_nt = credential.ntlm_hash
            if ":" not in lm_nt:
                lm_nt = f"aad3b435b51404eeaad3b435b51404ee:{lm_nt}"
            kwargs["password"] = lm_nt

        if method == AuthMethod.CERTIFICATE:
            kwargs["auth"] = "certificate"
            kwargs["cert_pem"] = credential.certificate
            kwargs["cert_key_pem"] = credential.certificate_key
            kwargs.pop("password", None)

        return PSRPClient(**kwargs)

    @staticmethod
    def _create_pywinrm_session(
        config: TransportConfig,
        credential: Credential,
    ) -> Any:
        """Build a ``winrm.Session`` with the appropriate auth transport (fallback)."""
        host = config.host
        port = config.port
        use_ssl = config.ssl

        if port is None:
            port = 5986 if use_ssl else 5985

        scheme = "https" if use_ssl or port == 5986 else "http"
        endpoint = f"{scheme}://{host}:{port}/wsman"

        method = credential.auth_method

        session_kwargs: dict[str, Any] = {
            "server_cert_validation": "validate" if config.ssl_verify else "ignore",
            "operation_timeout_sec": config.timeout,
            "read_timeout_sec": config.timeout + 10,
        }

        if method == AuthMethod.KERBEROS:
            session = winrm.Session(
                endpoint,
                auth=(credential.username, credential.password),
                transport="kerberos",
                **session_kwargs,
            )
        elif method == AuthMethod.CERTIFICATE:
            session = winrm.Session(
                endpoint,
                auth=(None, None),
                transport="certificate",
                cert_pem=credential.certificate,
                cert_key_pem=credential.certificate_key,
                **session_kwargs,
            )
        elif method == AuthMethod.NTLM_HASH:
            lm_nt = credential.ntlm_hash
            if ":" not in lm_nt:
                lm_nt = f"aad3b435b51404eeaad3b435b51404ee:{lm_nt}"
            username = credential.username
            if credential.domain:
                username = f"{credential.domain}\\{credential.username}"
            session = winrm.Session(
                endpoint,
                auth=(username, lm_nt),
                transport="ntlm",
                **session_kwargs,
            )
        else:
            username = credential.username
            if credential.domain:
                username = f"{credential.domain}\\{credential.username}"
            session = winrm.Session(
                endpoint,
                auth=(username, credential.password),
                transport="ntlm",
                **session_kwargs,
            )

        return session

    def _ensure_connected(self) -> None:
        if not self._connected:
            raise ConnectionError(
                "WinRM transport is not connected.  Call connect() first.",
                protocol=TransportProtocol.WINRM,
            )
