"""
winxploit.transport.psrp - PowerShell Remoting Protocol transport (pypsrp)
==========================================================================

Concrete transport implementation using the ``pypsrp`` library for native
PowerShell Remoting Protocol (MS-PSRP over WS-Man).

Unlike pywinrm which uses WinRS (cmd.exe shell creation requiring admin
privileges), PSRP connects directly to the PowerShell host.  This means
**non-admin users** in the "Remote Management Users" group can execute
commands -- matching the behaviour of ``evil-winrm`` and ``Enter-PSSession``.

Supports password, NTLM-hash, and Kerberos authentication.  Both HTTP
(TCP 5985) and HTTPS (TCP 5986) endpoints are handled.

File upload and download are performed via PowerShell Base64
encoding/decoding within the PSRP runspace.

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
    from pypsrp.powershell import PowerShell, RunspacePool
    from pypsrp.wsman import WSMan

    _HAS_PSRP = True
except ImportError:
    _HAS_PSRP = False


def _require_psrp() -> None:
    if not _HAS_PSRP:
        raise ImportError(
            "The 'pypsrp' library is required for the PSRP transport.  "
            "Install it with:  pip install pypsrp"
        )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_UPLOAD_CHUNK_SIZE: int = 28000  # ~28 KB per chunk


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_cmd_script(command: str) -> str:
    """Build a PowerShell snippet that runs *command* via ``cmd /c``.

    Single-quote wrapping is used instead of double-quote wrapping so that
    an embedded ``"`` in *command* cannot break out of the cmd invocation
    context.  PowerShell single-quoted strings treat every character
    literally except ``'`` itself, which must be doubled.

    Examples
    --------
    >>> _build_cmd_script("whoami")
    "cmd /c 'whoami' | Out-String"
    >>> _build_cmd_script('echo "hi"')
    "cmd /c 'echo \"hi\"' | Out-String"   # " harmless inside single quotes
    >>> _build_cmd_script("it's a test")
    "cmd /c 'it''s a test' | Out-String"
    """
    # Double any literal single-quotes so PowerShell's single-quoted string
    # syntax is not broken by user input.
    safe = command.replace("'", "''")
    return f"cmd /c '{safe}' | Out-String"


# ---------------------------------------------------------------------------
# PSRP Transport
# ---------------------------------------------------------------------------

class PsrpTransport(BaseTransport):
    """PSRP transport backed by ``pypsrp``.

    Uses native PowerShell Remoting Protocol instead of WinRS.  This is
    the same protocol used by ``evil-winrm`` and PowerShell's
    ``Enter-PSSession``, allowing connections from non-admin users that
    are members of "Remote Management Users".

    All commands are executed as PowerShell scripts within a persistent
    ``RunspacePool``.  The ``execute()`` method wraps cmd.exe commands
    via ``cmd /c`` for compatibility, while ``execute_ps()`` runs scripts
    natively.
    """

    protocol: TransportProtocol = TransportProtocol.PSRP

    capabilities: frozenset[TransportCapability] = frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    })

    def __init__(self) -> None:
        _require_psrp()
        super().__init__()

        self._wsman: Any | None = None       # pypsrp.wsman.WSMan
        self._pool: Any | None = None        # pypsrp.powershell.RunspacePool

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    async def connect(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> bool:
        """Establish a PSRP connection via WSMan + RunspacePool.

        The RunspacePool is opened and validated by running ``$env:COMPUTERNAME``
        to confirm the session is live.
        """
        self._config = config
        self._credential = credential

        loop = asyncio.get_running_loop()

        try:
            self._wsman, self._pool = await loop.run_in_executor(
                None,
                self._create_connection,
                config,
                credential,
            )

            # Validate by running a trivial command (pool is open but
            # _connected is not yet True, so skip the guard).
            result = await self._run_ps_internal(
                "$env:COMPUTERNAME | Out-String", timeout=15, _skip_connected_check=True,
            )
            if result.stdout.strip():
                self._connected = True
                logger.info(
                    "PSRP session established to %s (%s) as %s",
                    config.host,
                    result.stdout.strip(),
                    credential.display_name,
                )
                return True

            raise ConnectionError(
                "PSRP session probe returned empty output.",
                protocol=TransportProtocol.PSRP,
            )

        except AuthenticationError:
            self._connected = False
            raise
        except ConnectionError:
            self._connected = False
            raise
        except Exception as exc:
            self._connected = False
            err_lower = str(exc).lower()
            if "401" in err_lower or "unauthorized" in err_lower or "auth" in err_lower:
                raise AuthenticationError(
                    f"PSRP authentication failed for {credential.display_name}@{config.host}: {exc}",
                    protocol=TransportProtocol.PSRP,
                ) from exc
            raise ConnectionError(
                f"PSRP connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.PSRP,
            ) from exc

    async def disconnect(self) -> None:
        """Close the RunspacePool and WSMan connection."""
        loop = asyncio.get_running_loop()

        if self._pool is not None:
            try:
                await loop.run_in_executor(None, self._pool.close)
            except Exception:
                pass
            self._pool = None

        self._wsman = None
        self._connected = False
        logger.info("PSRP session closed.")

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* via ``cmd /c`` wrapped in PowerShell over PSRP.

        For native PowerShell execution, use :meth:`execute_ps` instead.
        """
        # Use single-quote wrapping (via _build_cmd_script) so an embedded
        # double-quote in *command* cannot break out of the cmd /c argument.
        ps_script = _build_cmd_script(command)
        return await self._run_ps_internal(ps_script, timeout=timeout)

    async def execute_ps(self, script: str, *, timeout: int = 30) -> CommandResult:
        """Execute a PowerShell script natively over PSRP.

        This runs the script directly in the PowerShell host -- no
        encoding or wrapping needed.  Output is piped through
        ``Out-String`` to ensure proper text serialisation.
        """
        # Append Out-String if not already present, to avoid
        # FormatEntryData objects in output.
        if "Out-String" not in script:
            script = f"{script} | Out-String"
        return await self._run_ps_internal(script, timeout=timeout)

    # ------------------------------------------------------------------
    # File transfer
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload *local_path* to *remote_path* via Base64 over PSRP."""
        self._ensure_connected()

        if not os.path.isfile(local_path):
            raise FileTransferError(
                f"Local file not found: {local_path}",
                protocol=TransportProtocol.PSRP,
            )

        with open(local_path, "rb") as fh:
            raw = fh.read()

        file_size = len(raw)
        total_chunks = max(1, math.ceil(file_size / _UPLOAD_CHUNK_SIZE))

        for idx in range(total_chunks):
            offset = idx * _UPLOAD_CHUNK_SIZE
            chunk = raw[offset: offset + _UPLOAD_CHUNK_SIZE]
            b64_chunk = base64.b64encode(chunk).decode("ascii")

            if idx == 0:
                ps_script = (
                    f'$Path = "{remote_path}"\n'
                    f'$B64 = "{b64_chunk}"\n'
                    f"$bytes = [System.Convert]::FromBase64String($B64)\n"
                    f"[IO.File]::WriteAllBytes($Path, $bytes)\n"
                )
            else:
                ps_script = (
                    f'$Path = "{remote_path}"\n'
                    f'$B64 = "{b64_chunk}"\n'
                    f"$bytes = [System.Convert]::FromBase64String($B64)\n"
                    f"$stream = [IO.File]::Open($Path, [IO.FileMode]::Append)\n"
                    f"$stream.Write($bytes, 0, $bytes.Length)\n"
                    f"$stream.Close()\n"
                )

            try:
                result = await self._run_ps_internal(ps_script, timeout=60)
                if result.return_code != 0:
                    raise FileTransferError(
                        f"Upload chunk {idx + 1}/{total_chunks} failed: {result.stderr}",
                        protocol=TransportProtocol.PSRP,
                    )
            except FileTransferError:
                raise
            except Exception as exc:
                raise FileTransferError(
                    f"Upload to {remote_path} failed at chunk {idx + 1}: {exc}",
                    protocol=TransportProtocol.PSRP,
                ) from exc

        logger.info(
            "Uploaded %s -> %s (%d bytes, %d chunks) via PSRP",
            local_path,
            remote_path,
            file_size,
            total_chunks,
        )
        return True

    async def download(self, remote_path: str, local_path: str) -> bool:
        """Download *remote_path* to *local_path* via Base64 over PSRP."""
        self._ensure_connected()

        ps_script = (
            f'$bytes = [IO.File]::ReadAllBytes("{remote_path}")\n'
            f"[System.Convert]::ToBase64String($bytes)\n"
        )

        try:
            result = await self._run_ps_internal(ps_script, timeout=120)
        except Exception as exc:
            raise FileTransferError(
                f"Download of {remote_path} failed: {exc}",
                protocol=TransportProtocol.PSRP,
            ) from exc

        if result.return_code != 0:
            raise FileTransferError(
                f"Download PS script error: {result.stderr}",
                protocol=TransportProtocol.PSRP,
            )

        b64_data = result.stdout.strip()
        if not b64_data:
            raise FileTransferError(
                f"Download returned empty data for {remote_path}.",
                protocol=TransportProtocol.PSRP,
            )

        try:
            raw = base64.b64decode(b64_data)
        except Exception as exc:
            raise FileTransferError(
                f"Base64 decode failed for {remote_path}: {exc}",
                protocol=TransportProtocol.PSRP,
            ) from exc

        os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
        with open(local_path, "wb") as fh:
            fh.write(raw)

        logger.info("Downloaded %s -> %s (%d bytes) via PSRP", remote_path, local_path, len(raw))
        return True

    # ------------------------------------------------------------------
    # Liveness
    # ------------------------------------------------------------------

    async def is_alive(self) -> bool:
        """Probe the PSRP session with a lightweight command."""
        if not self._connected or self._pool is None:
            return False
        try:
            result = await self._run_ps_internal("'alive' | Out-String", timeout=10)
            return "alive" in result.stdout
        except Exception:
            self._connected = False
            return False

    # ==================================================================
    # Private helpers
    # ==================================================================

    async def _run_ps_internal(
        self, script: str, *, timeout: int = 30, _skip_connected_check: bool = False,
    ) -> CommandResult:
        """Execute a PowerShell script within the persistent RunspacePool.

        This is the core execution method used by all public methods.
        Runs the blocking pypsrp calls in a thread executor to maintain
        async compatibility.
        """
        if not _skip_connected_check:
            self._ensure_connected()
        assert self._pool is not None

        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            stdout, stderr, had_errors = await asyncio.wait_for(
                loop.run_in_executor(None, self._invoke_script, script),
                timeout=timeout,
            )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"PSRP command timed out after {timeout}s",
                protocol=TransportProtocol.PSRP,
            ) from exc
        except TimeoutError:
            raise
        except AuthenticationError:
            self._connected = False
            raise
        except Exception as exc:
            err_lower = str(exc).lower()
            if "401" in err_lower or "unauthorized" in err_lower:
                self._connected = False
                raise AuthenticationError(
                    f"PSRP authentication failed: {exc}",
                    protocol=TransportProtocol.PSRP,
                ) from exc
            raise CommandExecutionError(
                f"PSRP command execution failed: {exc}",
                protocol=TransportProtocol.PSRP,
            ) from exc

        elapsed = time.monotonic() - start

        return CommandResult(
            stdout=stdout,
            stderr=stderr,
            return_code=1 if had_errors else 0,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.PSRP,
        )

    def _invoke_script(self, script: str) -> tuple[str, str, bool]:
        """Synchronously invoke a PowerShell script.  Runs in thread executor.

        Returns (stdout, stderr, had_errors).
        """
        ps = PowerShell(self._pool)
        ps.add_script(script)
        ps.invoke()

        # Collect stdout from output objects.
        stdout_parts: list[str] = []
        for item in ps.output:
            stdout_parts.append(str(item).rstrip())
        stdout = "\n".join(stdout_parts).strip()

        # Collect stderr from error stream.
        stderr_parts: list[str] = []
        for err in ps.streams.error:
            stderr_parts.append(str(err).rstrip())
        stderr = "\n".join(stderr_parts).strip()

        had_errors = ps.had_errors

        return stdout, stderr, had_errors

    @staticmethod
    def _create_connection(
        config: TransportConfig,
        credential: Credential,
    ) -> tuple[Any, Any]:
        """Build WSMan + RunspacePool.  Runs in thread executor.

        Returns (wsman, opened_pool).
        """
        host = config.host
        port = config.port
        use_ssl = config.ssl

        if port is None:
            port = 5986 if use_ssl else 5985

        # Determine authentication method.
        method = credential.auth_method

        wsman_kwargs: dict[str, Any] = {
            "port": port,
            "ssl": use_ssl or port == 5986,
            "connection_timeout": config.timeout,
            "read_timeout": config.timeout + 10,
        }

        if not config.ssl_verify:
            wsman_kwargs["cert_validation"] = False

        if method == AuthMethod.KERBEROS:
            wsman_kwargs["auth"] = "kerberos"
            username = credential.username
            if credential.domain:
                username = f"{credential.username}@{credential.domain.upper()}"
            wsman_kwargs["username"] = username
            wsman_kwargs["password"] = credential.password
        elif method == AuthMethod.NTLM_HASH:
            wsman_kwargs["auth"] = "ntlm"
            username = credential.username
            if credential.domain:
                username = f"{credential.domain}\\{credential.username}"
            wsman_kwargs["username"] = username
            # pypsrp accepts NT hash directly as password for NTLM auth.
            nt_hash = credential.ntlm_hash
            if ":" in nt_hash:
                nt_hash = nt_hash.split(":")[-1]
            wsman_kwargs["password"] = nt_hash
        else:
            # Password authentication via NTLM.
            wsman_kwargs["auth"] = "ntlm"
            username = credential.username
            if credential.domain:
                username = f"{credential.domain}\\{credential.username}"
            wsman_kwargs["username"] = username
            wsman_kwargs["password"] = credential.password

        wsman = WSMan(host, **wsman_kwargs)

        pool = RunspacePool(wsman)
        pool.open()

        return wsman, pool

    def _ensure_connected(self) -> None:
        if not self._connected or self._pool is None:
            raise ConnectionError(
                "PSRP transport is not connected.  Call connect() first.",
                protocol=TransportProtocol.PSRP,
            )
