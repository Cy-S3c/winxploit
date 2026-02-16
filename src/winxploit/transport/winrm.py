"""
winxploit.transport.winrm - WinRM transport (pywinrm)
=====================================================

Concrete transport implementation using the ``pywinrm`` library for
Windows Remote Management (WS-Management) connections.

Supports password, NTLM-hash, Kerberos, and certificate authentication.
Both HTTP (TCP 5985) and HTTPS (TCP 5986) endpoints are handled, with a
toggle for SSL certificate validation.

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
# Conditional import
# ---------------------------------------------------------------------------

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

    # Provide stub types so the module can be loaded without pywinrm.
    class WinRMTransportError(Exception):  # type: ignore[no-redef]
        pass

    class WinRMOperationTimeoutError(Exception):  # type: ignore[no-redef]
        pass

    class InvalidCredentialsError(Exception):  # type: ignore[no-redef]
        pass


def _require_winrm() -> None:
    if not _HAS_WINRM:
        raise ImportError(
            "The 'pywinrm' library is required for the WinRM transport.  "
            "Install it with:  pip install pywinrm"
        )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_UPLOAD_CHUNK_SIZE: int = 28000  # ~28 KB per chunk to stay under WinRM limits
_PS_WRITE_CHUNK: str = r"""
param([string]$Path, [string]$B64)
$bytes = [System.Convert]::FromBase64String($B64)
[IO.File]::WriteAllBytes($Path, $bytes)
"""
_PS_APPEND_CHUNK: str = r"""
param([string]$Path, [string]$B64)
$bytes = [System.Convert]::FromBase64String($B64)
$stream = [IO.File]::Open($Path, [IO.FileMode]::Append)
$stream.Write($bytes, 0, $bytes.Length)
$stream.Close()
"""
_PS_READ_FILE: str = r"""
param([string]$Path)
$bytes = [IO.File]::ReadAllBytes($Path)
[System.Convert]::ToBase64String($bytes)
"""


# ---------------------------------------------------------------------------
# WinRM Transport
# ---------------------------------------------------------------------------

class WinrmTransport(BaseTransport):
    """WinRM transport backed by ``pywinrm``.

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

        self._session: Any | None = None  # winrm.Session

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        """Create a WinRM session to the remote host.

        The pywinrm library is session-less in the traditional sense: it
        creates a new HTTP request per command.  ``connect`` validates
        reachability by running a lightweight command (``hostname``).
        """
        self._config = config
        self._credential = credential

        loop = asyncio.get_running_loop()

        try:
            self._session = await loop.run_in_executor(
                None,
                self._create_session,
                config,
                credential,
            )
            # Validate the session by running a trivial command.
            result = await loop.run_in_executor(
                None,
                self._session.run_cmd,
                "hostname",
            )
            if result.status_code != 0 and not result.std_out.strip():
                raise ConnectionError(
                    "WinRM session probe returned non-zero without output.",
                    protocol=TransportProtocol.WINRM,
                )

            self._connected = True
            logger.info(
                "WinRM session established to %s as %s",
                config.host,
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
        except Exception as exc:
            self._connected = False
            raise ConnectionError(
                f"WinRM connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

    async def disconnect(self) -> None:
        """Discard the WinRM session."""
        self._session = None
        self._connected = False
        logger.info("WinRM session closed.")

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* via ``cmd.exe`` over WinRM."""
        self._ensure_connected()
        assert self._session is not None

        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            resp = await asyncio.wait_for(
                loop.run_in_executor(None, self._session.run_cmd, command),
                timeout=timeout,
            )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"WinRM command timed out after {timeout}s: {command!r}",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except WinRMOperationTimeoutError as exc:
            raise TimeoutError(
                f"WinRM operation timed out: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except Exception as exc:
            raise CommandExecutionError(
                f"WinRM command execution failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=resp.std_out.decode("utf-8", errors="replace").strip(),
            stderr=resp.std_err.decode("utf-8", errors="replace").strip(),
            return_code=resp.status_code,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.WINRM,
        )

    async def execute_ps(self, script: str, *, timeout: int = 30) -> CommandResult:
        """Execute a PowerShell script natively over WinRM.

        This override uses pywinrm's ``run_ps`` which streams the script
        directly to a PowerShell host instead of encoding it externally.
        """
        self._ensure_connected()
        assert self._session is not None

        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            resp = await asyncio.wait_for(
                loop.run_in_executor(None, self._session.run_ps, script),
                timeout=timeout,
            )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"WinRM PS timed out after {timeout}s",
                protocol=TransportProtocol.WINRM,
            ) from exc
        except Exception as exc:
            raise CommandExecutionError(
                f"WinRM PowerShell execution failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=resp.std_out.decode("utf-8", errors="replace").strip(),
            stderr=resp.std_err.decode("utf-8", errors="replace").strip(),
            return_code=resp.status_code,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.WINRM,
        )

    # ------------------------------------------------------------------
    # File transfer
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload *local_path* to *remote_path* via Base64 over PowerShell.

        Large files are split into chunks to stay within WinRM message size
        limits.  The first chunk writes the file; subsequent chunks append.
        """
        self._ensure_connected()
        assert self._session is not None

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

            if idx == 0:
                # First chunk: create/overwrite the file.
                ps = _PS_WRITE_CHUNK.strip()
            else:
                # Subsequent chunks: append.
                ps = _PS_APPEND_CHUNK.strip()

            full_script = f'{ps}\n& {{ param($P,$B) . {{ {ps} }} -Path $P -B64 $B }} -P "{remote_path}" -B64 "{b64_chunk}"'

            # Simpler invocation: inline parameters directly.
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
                resp = await loop.run_in_executor(
                    None, self._session.run_ps, full_script,
                )
                if resp.status_code != 0:
                    stderr = resp.std_err.decode("utf-8", errors="replace")
                    raise FileTransferError(
                        f"Upload chunk {idx + 1}/{total_chunks} failed: {stderr}",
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
        assert self._session is not None

        loop = asyncio.get_running_loop()

        ps_script = (
            f'$bytes = [IO.File]::ReadAllBytes("{remote_path}")\n'
            f"[System.Convert]::ToBase64String($bytes)\n"
        )

        try:
            resp = await loop.run_in_executor(
                None, self._session.run_ps, ps_script,
            )
        except Exception as exc:
            raise FileTransferError(
                f"Download of {remote_path} failed: {exc}",
                protocol=TransportProtocol.WINRM,
            ) from exc

        if resp.status_code != 0:
            stderr = resp.std_err.decode("utf-8", errors="replace")
            raise FileTransferError(
                f"Download PS script error: {stderr}",
                protocol=TransportProtocol.WINRM,
            )

        b64_data = resp.std_out.decode("utf-8", errors="replace").strip()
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
        if not self._connected or self._session is None:
            return False
        try:
            result = await self.execute("echo alive", timeout=10)
            return result.return_code == 0
        except Exception:
            self._connected = False
            return False

    # ==================================================================
    # Private helpers
    # ==================================================================

    @staticmethod
    def _create_session(
        config: TransportConfig,
        credential: Credential,
    ) -> winrm.Session:
        """Build a ``winrm.Session`` with the appropriate auth transport."""
        host = config.host
        port = config.port
        use_ssl = config.ssl

        # Determine scheme and port.
        if port is None:
            port = 5986 if use_ssl else 5985

        scheme = "https" if use_ssl or port == 5986 else "http"
        endpoint = f"{scheme}://{host}:{port}/wsman"

        method = credential.auth_method

        # Build session kwargs depending on auth method.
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
            # pywinrm supports pass-the-hash via NTLM when the password
            # is supplied as the NT hash (prefixed with ``00000000...:``)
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
            # Plain password authentication (NTLM transport by default).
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
        if not self._connected or self._session is None:
            raise ConnectionError(
                "WinRM transport is not connected.  Call connect() first.",
                protocol=TransportProtocol.WINRM,
            )
