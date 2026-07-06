"""
winxploit.transport.wmi - WMI transport (Impacket DCOM)
=======================================================

Concrete transport implementation that uses Impacket's DCOM runtime
to invoke ``Win32_Process.Create()`` for remote command execution on
Windows targets.

Command output is captured via a temporary file on the ``ADMIN$`` share
which is subsequently read back over SMB (the same approach used by
*wmiexec*).

Supports password, NTLM-hash, and Kerberos authentication.
Default port: **135** (DCOM endpoint mapper).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import logging
import os
import random
import string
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
    parse_exit_code_marker,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Conditional Impacket imports
# ---------------------------------------------------------------------------

try:
    from impacket.dcerpc.v5.dcom import wmi as impacket_wmi
    from impacket.dcerpc.v5.dcomrt import DCOMConnection
    from impacket.dcerpc.v5.dtypes import NULL
    from impacket.smbconnection import SMBConnection

    _HAS_IMPACKET = True
except ImportError:
    _HAS_IMPACKET = False


def _require_impacket() -> None:
    if not _HAS_IMPACKET:
        raise ImportError(
            "The 'impacket' library is required for the WMI transport.  "
            "Install it with:  pip install impacket"
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _random_name(length: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))


def _parse_lm_nt(ntlm_hash: str) -> tuple[str, str]:
    if ":" in ntlm_hash:
        lm, nt = ntlm_hash.split(":", 1)
        return lm, nt
    return "aad3b435b51404eeaad3b435b51404ee", ntlm_hash


def _build_process_command(command: str, output_path: str) -> str:
    """Build the ``Win32_Process.Create`` command line that runs *command* and
    captures its real exit code.

    ``/V:ON`` enables delayed expansion so ``!ERRORLEVEL!`` is sampled after
    *command* runs.  *command* is NOT wrapped in outer quotes so a *command*
    containing a double-quote is not broken; ``/c`` consumes the whole line,
    so the trailing ``& echo`` still runs.
    """
    return (
        f"cmd.exe /Q /V:ON /c {command} 1> {output_path} 2>&1 & "
        f"echo __WX_RC__!ERRORLEVEL!>> {output_path}"
    )


# ---------------------------------------------------------------------------
# WMI Transport
# ---------------------------------------------------------------------------

class WmiTransport(BaseTransport):
    """WMI transport via Impacket's DCOM runtime.

    Execution flow
    --------------
    1. A DCOM connection is established to the target on port 135.
    2. The ``IWbemServices`` interface is obtained for the
       ``root\\cimv2`` namespace.
    3. ``Win32_Process.Create()`` runs the requested command, redirecting
       stdout/stderr to a temp file under ``C:\\Windows\\Temp``.
    4. The output file is retrieved over SMB (``C$`` share) and then
       deleted.

    A secondary SMB connection is maintained for output retrieval and
    file-transfer operations.
    """

    protocol: TransportProtocol = TransportProtocol.WMI

    capabilities: frozenset[TransportCapability] = frozenset({
        TransportCapability.EXECUTE_CMD,
        TransportCapability.EXECUTE_PS,
        TransportCapability.FILE_UPLOAD,
        TransportCapability.FILE_DOWNLOAD,
    })

    _OUTPUT_SHARE: str = "C$"

    def __init__(self) -> None:
        _require_impacket()
        super().__init__()

        self._dcom: Any | None = None       # DCOMConnection
        self._wbem: Any | None = None       # IWbemServices proxy
        self._smb_conn: Any | None = None   # SMBConnection for file I/O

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
                "WMI/DCOM connection established to %s as %s",
                config.host,
                credential.display_name,
            )
            return True

        except Exception as exc:
            self._connected = False
            err_lower = str(exc).lower()
            if "access" in err_lower and "denied" in err_lower:
                raise AuthenticationError(
                    f"WMI authentication failed for {credential.display_name}@{config.host}: {exc}",
                    protocol=TransportProtocol.WMI,
                ) from exc
            if "logon" in err_lower or "credentials" in err_lower:
                raise AuthenticationError(
                    f"WMI authentication failed for {credential.display_name}@{config.host}: {exc}",
                    protocol=TransportProtocol.WMI,
                ) from exc
            raise ConnectionError(
                f"WMI connection to {config.host} failed: {exc}",
                protocol=TransportProtocol.WMI,
            ) from exc

    async def disconnect(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._disconnect_sync)
        self._connected = False
        logger.info("WMI/DCOM connection closed.")

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute(self, command: str, *, timeout: int = 30) -> CommandResult:
        """Execute *command* via ``Win32_Process.Create()``.

        Output is redirected to a temp file and retrieved over SMB.
        """
        self._ensure_connected()

        loop = asyncio.get_running_loop()
        start = time.monotonic()

        try:
            stdout = await asyncio.wait_for(
                loop.run_in_executor(None, self._wmi_exec, command),
                timeout=timeout,
            )
        except builtins.TimeoutError as exc:
            raise TimeoutError(
                f"WMI command timed out after {timeout}s: {command!r}",
                protocol=TransportProtocol.WMI,
            ) from exc
        except Exception as exc:
            raise CommandExecutionError(
                f"WMI command execution failed: {exc}",
                protocol=TransportProtocol.WMI,
            ) from exc

        elapsed = time.monotonic() - start

        # Extract the real exit code from the __WX_RC__ marker appended by
        # _wmi_exec.  Falls back to 0 (preserving pre-marker behaviour) when
        # the marker is absent — e.g. targets where delayed expansion is off.
        code, clean = parse_exit_code_marker(stdout)
        return CommandResult(
            stdout=clean,
            stderr="",
            return_code=code if code is not None else 0,
            execution_time=elapsed,
            transport_protocol=TransportProtocol.WMI,
        )

    # ------------------------------------------------------------------
    # File transfer (piggy-backed on the secondary SMB connection)
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        self._ensure_connected()
        assert self._smb_conn is not None

        if not os.path.isfile(local_path):
            raise FileTransferError(
                f"Local file not found: {local_path}",
                protocol=TransportProtocol.WMI,
            )

        share, rel = self._split_unc(remote_path)
        loop = asyncio.get_running_loop()

        try:
            await loop.run_in_executor(
                None, self._upload_sync, share, rel, local_path,
            )
            logger.info("WMI/SMB uploaded %s -> %s", local_path, remote_path)
            return True
        except Exception as exc:
            raise FileTransferError(
                f"WMI upload failed ({local_path} -> {remote_path}): {exc}",
                protocol=TransportProtocol.WMI,
            ) from exc

    async def download(self, remote_path: str, local_path: str) -> bool:
        self._ensure_connected()
        assert self._smb_conn is not None

        share, rel = self._split_unc(remote_path)
        loop = asyncio.get_running_loop()

        try:
            await loop.run_in_executor(
                None, self._download_sync, share, rel, local_path,
            )
            logger.info("WMI/SMB downloaded %s -> %s", remote_path, local_path)
            return True
        except Exception as exc:
            raise FileTransferError(
                f"WMI download failed ({remote_path} -> {local_path}): {exc}",
                protocol=TransportProtocol.WMI,
            ) from exc

    # ------------------------------------------------------------------
    # Liveness
    # ------------------------------------------------------------------

    async def is_alive(self) -> bool:
        if not self._connected or self._wbem is None:
            return False
        try:
            # Lightweight WMI query to validate the connection.
            result = await self.execute("echo alive", timeout=10)
            return "alive" in result.stdout.lower()
        except Exception:
            self._connected = False
            return False

    # ==================================================================
    # Private / synchronous helpers
    # ==================================================================

    def _connect_sync(
        self,
        config: TransportConfig,
        credential: Credential,
    ) -> None:
        """Establish both the DCOM (WMI) and auxiliary SMB connections."""
        host = config.host

        method = credential.auth_method
        domain = credential.domain or ""
        username = credential.username
        password = credential.password
        lmhash = ""
        nthash = ""
        aes_key = ""
        do_kerberos = False

        if method == AuthMethod.NTLM_HASH:
            lmhash, nthash = _parse_lm_nt(credential.ntlm_hash)
        elif method == AuthMethod.KERBEROS:
            do_kerberos = True
            aes_key = credential.aes_key

        # ---- DCOM / WMI ----
        self._dcom = DCOMConnection(
            host,
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            aesKey=aes_key,
            doKerberos=do_kerberos,
        )

        # Obtain IWbemLevel1Login -> IWbemServices for root\cimv2
        iface = self._dcom.CoCreateInstanceEx(
            impacket_wmi.CLSID_WbemLevel1Login,
            impacket_wmi.IID_IWbemLevel1Login,
        )
        i_wbem_login = impacket_wmi.IWbemLevel1Login(iface)
        self._wbem = i_wbem_login.NTLMLogin("//./root/cimv2", NULL, NULL)
        i_wbem_login.RemRelease()

        # ---- Auxiliary SMB connection for output retrieval ----
        self._smb_conn = SMBConnection(host, host, sess_port=445, timeout=config.timeout)
        if method == AuthMethod.NTLM_HASH:
            self._smb_conn.login(username, "", domain, lmhash=lmhash, nthash=nthash)
        elif method == AuthMethod.KERBEROS:
            self._smb_conn.kerberosLogin(
                username, password, domain, lmhash="", nthash="",
                aesKey=aes_key,
            )
        else:
            self._smb_conn.login(username, password, domain)

    def _disconnect_sync(self) -> None:
        if self._dcom is not None:
            with contextlib.suppress(Exception):
                self._dcom.disconnect()
            self._dcom = None

        self._wbem = None

        if self._smb_conn is not None:
            with contextlib.suppress(Exception):
                self._smb_conn.close()
            self._smb_conn = None

    # ------------------------------------------------------------------
    # WMI execution core
    # ------------------------------------------------------------------

    def _wmi_exec(self, command: str) -> str:
        """Run *command* via ``Win32_Process.Create`` and return output."""
        assert self._wbem is not None
        assert self._smb_conn is not None

        output_file = _random_name(8) + ".tmp"
        output_path = f"C:\\Windows\\Temp\\{output_file}"

        # Build the command line (see _build_process_command): redirects output
        # and appends a __WX_RC__<code> marker for real-exit-code reporting.
        # NOTE: validate on a live target before relying on this in production.
        full_cmd = _build_process_command(command, output_path)

        # Call Win32_Process.Create
        win32_process, _ = self._wbem.GetObject("Win32_Process")
        resp = win32_process.Create(full_cmd, "C:\\Windows\\Temp", None)

        # resp typically contains (ProcessId, ReturnValue)
        # ReturnValue == 0 means the process was created successfully.
        return_value = resp.ReturnValue if hasattr(resp, "ReturnValue") else 0
        if return_value != 0:
            raise CommandExecutionError(
                f"Win32_Process.Create returned {return_value}",
                protocol=TransportProtocol.WMI,
            )

        # Wait for the process to finish and write output.
        # We poll by trying to read the output file.
        output = self._poll_output_file(output_file)

        return output

    def _poll_output_file(
        self,
        filename: str,
        max_wait: float = 30.0,
        interval: float = 0.5,
    ) -> str:
        """Poll the SMB share until the output file appears, then read it."""
        assert self._smb_conn is not None

        share = self._OUTPUT_SHARE
        path = f"\\Windows\\Temp\\{filename}"

        deadline = time.monotonic() + max_wait
        output = b""

        while time.monotonic() < deadline:
            try:
                buf = bytearray()

                def _store(data: bytes) -> None:
                    buf.extend(data)

                self._smb_conn.getFile(share, path, _store)
                output = bytes(buf)
                break
            except Exception:
                time.sleep(interval)
        else:
            # Timeout – return whatever we have.
            return ""

        # Delete the output file.
        with contextlib.suppress(Exception):
            self._smb_conn.deleteFile(share, path)

        return output.decode("utf-8", errors="replace").strip()

    # ------------------------------------------------------------------
    # File-transfer helpers (via secondary SMB)
    # ------------------------------------------------------------------

    @staticmethod
    def _split_unc(windows_path: str) -> tuple[str, str]:
        windows_path = windows_path.replace("/", "\\")
        if len(windows_path) >= 2 and windows_path[1] == ":":
            drive = windows_path[0].upper()
            return f"{drive}$", windows_path[2:]
        return "C$", windows_path

    def _upload_sync(self, share: str, remote_path: str, local_path: str) -> None:
        assert self._smb_conn is not None
        with open(local_path, "rb") as fh:
            self._smb_conn.putFile(share, remote_path, fh.read)

    def _download_sync(self, share: str, remote_path: str, local_path: str) -> None:
        assert self._smb_conn is not None
        os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
        with open(local_path, "wb") as fh:
            self._smb_conn.getFile(share, remote_path, fh.write)

    # ------------------------------------------------------------------
    # Guards
    # ------------------------------------------------------------------

    def _ensure_connected(self) -> None:
        if not self._connected or self._wbem is None:
            raise ConnectionError(
                "WMI transport is not connected.  Call connect() first.",
                protocol=TransportProtocol.WMI,
            )
