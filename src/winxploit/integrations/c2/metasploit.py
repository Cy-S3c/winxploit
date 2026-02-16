"""
winxploit.integrations.c2.metasploit - Metasploit Framework Bridge
===================================================================

Provides :class:`MetasploitBridge`, which connects to a running
Metasploit Framework instance via its **msfrpcd** MessagePack-based RPC
API (default port 55553/TCP, TLS).

The bridge supports:

* Authenticating with ``auth.login`` and maintaining a session token.
* Listing and interacting with Meterpreter and shell sessions.
* Executing modules (exploits, auxiliaries, post) with arbitrary options.
* Creating, reading, and writing interactive consoles.
* Importing C2 sessions into the Winxploit session model.
* Exporting Winxploit sessions as Metasploit multi/handler listeners.

Usage
-----
::

    from winxploit.integrations.c2.metasploit import MetasploitBridge

    bridge = MetasploitBridge(
        host="10.0.0.1",
        port=55553,
        username="msf",
        password="s3cr3t",
        ssl=True,
    )

    if await bridge.connect():
        sessions = await bridge.list_sessions()
        for s in sessions:
            print(s.session_id, s.target_host, s.username)

        result = await bridge.execute_command(sessions[0].session_id, "sysinfo")
        print(result.stdout)

        await bridge.disconnect()

Dependencies
~~~~~~~~~~~~
* ``aiohttp`` -- async HTTP client (bundled in project deps).
* ``msgpack`` -- MessagePack serialisation (``pip install msgpack``).

Both are imported lazily so the module can be loaded even when they are
not installed; a clear error is raised at *connect-time* if they are
missing.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import ssl as _ssl
import time
import uuid
from typing import TYPE_CHECKING, Any

from winxploit.integrations.c2.base import (
    C2AuthenticationError,
    C2Bridge,
    C2BridgeError,
    C2CommandError,
    C2ConnectionError,
    C2FrameworkType,
    C2Session,
    C2SessionNotFoundError,
    CommandResult,
    SessionType,
    WinxploitSessionInfo,
    _parse_arch,
    _parse_os,
    _utcnow,
)

if TYPE_CHECKING:
    import aiohttp
    import msgpack  # noqa: F401 -- used for type hints only

logger = logging.getLogger("winxploit.integrations.c2.metasploit")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_HOST: str = "127.0.0.1"
_DEFAULT_PORT: int = 55553
_DEFAULT_USERNAME: str = "msf"
_DEFAULT_URI: str = "/api/"
_READ_POLL_INTERVAL: float = 0.5
_READ_POLL_MAX_WAIT: float = 10.0

# Meterpreter session type strings as returned by session.list
_METERPRETER_TYPES: frozenset[str] = frozenset({
    "meterpreter",
    "meterpreter_x86_win",
    "meterpreter_x64_win",
    "meterpreter_x86_linux",
    "meterpreter_x64_linux",
    "meterpreter_java",
    "meterpreter_python",
    "meterpreter_php",
})


# ---------------------------------------------------------------------------
# MetasploitBridge
# ---------------------------------------------------------------------------


class MetasploitBridge(C2Bridge):
    """Bridge to the Metasploit Framework via msfrpcd RPC.

    Parameters
    ----------
    host:
        IP address or hostname of the msfrpcd listener.
    port:
        TCP port (default ``55553``).
    username:
        RPC username (default ``msf``).
    password:
        RPC password.
    ssl:
        Whether to use TLS (default ``True``).
    verify_ssl:
        Whether to verify the server TLS certificate (default ``False``
        because msfrpcd commonly uses self-signed certificates).
    uri:
        URI path for the RPC endpoint (default ``/api/``).
    timeout:
        Default timeout for RPC calls in seconds.
    max_retries:
        Number of retries for transient failures.
    """

    FRAMEWORK_TYPE = C2FrameworkType.METASPLOIT

    def __init__(
        self,
        host: str = _DEFAULT_HOST,
        port: int = _DEFAULT_PORT,
        username: str = _DEFAULT_USERNAME,
        password: str = "",
        *,
        ssl: bool = True,
        verify_ssl: bool = False,
        uri: str = _DEFAULT_URI,
        timeout: float = 30.0,
        max_retries: int = 3,
    ) -> None:
        super().__init__(timeout=timeout, max_retries=max_retries)

        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._ssl = ssl
        self._verify_ssl = verify_ssl
        self._uri = uri if uri.endswith("/") else uri + "/"

        # Runtime state
        self._token: str = ""
        self._session: aiohttp.ClientSession | None = None
        self._msf_version: str = ""

        # Build the endpoint URL
        scheme = "https" if ssl else "http"
        self._endpoint = f"{scheme}://{host}:{port}{self._uri}"

    # -- Connection lifecycle -----------------------------------------------

    async def connect(self) -> bool:
        """Authenticate to msfrpcd and obtain an API token.

        Returns ``True`` on success.  Raises :class:`C2ConnectionError`
        when the server is unreachable and :class:`C2AuthenticationError`
        when the credentials are rejected.
        """
        try:
            import aiohttp as _aiohttp
            import msgpack as _msgpack  # noqa: F401,F811
        except ImportError as exc:
            raise C2BridgeError(
                "Required dependencies missing for MetasploitBridge. "
                "Install them with: pip install aiohttp msgpack"
            ) from exc

        self._logger.info(
            "Connecting to Metasploit RPC at %s", self._endpoint
        )

        ssl_context: _ssl.SSLContext | bool | None = None
        if self._ssl:
            if self._verify_ssl:
                ssl_context = _ssl.create_default_context()
            else:
                ssl_context = False  # aiohttp: disable verification

        try:
            connector = _aiohttp.TCPConnector(ssl=ssl_context)
            self._session = _aiohttp.ClientSession(
                connector=connector,
                timeout=_aiohttp.ClientTimeout(total=self._timeout),
            )

            # Authenticate
            resp = await self._rpc_call(
                "auth.login", [self._username, self._password]
            )

            if resp.get("result") != "success":
                error_msg = resp.get("error_message", "Unknown auth error")
                raise C2AuthenticationError(
                    f"Metasploit auth failed: {error_msg}"
                )

            self._token = resp["token"]
            self._connected = True
            self._last_check = _utcnow()
            self._last_error = ""

            # Fetch framework version
            try:
                version_resp = await self._rpc_call("core.version")
                self._msf_version = version_resp.get("version", "unknown")
                self._framework_version = self._msf_version
            except Exception:  # noqa: BLE001
                self._msf_version = "unknown"
                self._framework_version = "unknown"

            self._logger.info(
                "Connected to Metasploit %s at %s",
                self._msf_version,
                self._endpoint,
            )
            return True

        except C2BridgeError:
            raise
        except Exception as exc:
            self._last_error = str(exc)
            raise C2ConnectionError(
                f"Failed to connect to Metasploit RPC at {self._endpoint}: "
                f"{exc}"
            ) from exc

    async def disconnect(self) -> bool:
        """Log out from msfrpcd and close the HTTP session."""
        if not self._connected:
            return True

        try:
            if self._token:
                try:
                    await self._rpc_call("auth.logout", [self._token])
                except Exception:  # noqa: BLE001
                    pass  # best effort logout
                self._token = ""

            if self._session and not self._session.closed:
                await self._session.close()

            self._connected = False
            self._session = None
            self._logger.info("Disconnected from Metasploit at %s", self._endpoint)
            return True
        except Exception as exc:  # noqa: BLE001
            self._logger.warning("Error during disconnect: %s", exc)
            self._connected = False
            self._session = None
            return False

    # -- Session management -------------------------------------------------

    async def list_sessions(self) -> list[C2Session]:
        """List all active Meterpreter and shell sessions.

        Returns a list of :class:`C2Session` objects, one per session
        reported by ``session.list``.
        """
        self._require_connection()

        raw: dict[str, Any] = await self._rpc_call("session.list")

        sessions: list[C2Session] = []
        for sid_str, info in raw.items():
            # msfrpcd returns session IDs as string keys in the dict
            try:
                sid = str(sid_str)
            except (ValueError, TypeError):
                continue

            session_type_raw = info.get("type", "").lower()
            if any(mt in session_type_raw for mt in ("meterpreter",)):
                stype = SessionType.METERPRETER
            elif "shell" in session_type_raw:
                stype = SessionType.SHELL
            else:
                stype = SessionType.UNKNOWN

            last_checkin = _utcnow()
            via_exploit = info.get("via_exploit", "")
            via_payload = info.get("via_payload", "")

            sessions.append(
                C2Session(
                    session_id=sid,
                    session_type=stype,
                    target_host=info.get("session_host", ""),
                    target_port=int(info.get("session_port", 0)),
                    username=info.get("username", ""),
                    arch=_parse_arch(info.get("arch", "")),
                    os=_parse_os(info.get("platform", "")),
                    os_info=info.get("info", ""),
                    process_name=info.get("via_payload", ""),
                    process_id=0,
                    last_checkin=last_checkin,
                    is_alive=True,
                    extra={
                        "via_exploit": via_exploit,
                        "via_payload": via_payload,
                        "tunnel_local": info.get("tunnel_local", ""),
                        "tunnel_peer": info.get("tunnel_peer", ""),
                        "uuid": info.get("uuid", ""),
                        "exploit_uuid": info.get("exploit_uuid", ""),
                        "routes": info.get("routes", ""),
                        "desc": info.get("desc", ""),
                    },
                )
            )

        self._logger.debug("Listed %d Metasploit sessions", len(sessions))
        return sessions

    async def import_session(self, session_id: str) -> WinxploitSessionInfo:
        """Import a Metasploit session into Winxploit's session model.

        Parameters
        ----------
        session_id:
            The Metasploit session ID (as returned by ``session.list``).

        Returns
        -------
        WinxploitSessionInfo

        Raises
        ------
        C2SessionNotFoundError
            If the session does not exist.
        """
        self._require_connection()

        sessions = await self.list_sessions()
        target: C2Session | None = None
        for s in sessions:
            if s.session_id == session_id:
                target = s
                break

        if target is None:
            raise C2SessionNotFoundError(
                f"Metasploit session {session_id!r} not found. "
                f"Available sessions: {[s.session_id for s in sessions]}"
            )

        # Determine integrity level heuristically from the username
        integrity = "Medium"
        uname = target.username.lower()
        if "system" in uname or "nt authority\\system" in uname:
            integrity = "System"
        elif "admin" in uname:
            integrity = "High"

        transport_name = (
            "meterpreter"
            if target.session_type == SessionType.METERPRETER
            else "shell"
        )

        local_id = str(uuid.uuid4())

        info = WinxploitSessionInfo(
            host=target.target_host,
            port=target.target_port,
            transport=transport_name,
            user_context=target.username,
            integrity_level=integrity,
            session_id=local_id,
            os_info=target.os_info,
            arch=target.arch.value,
            source_framework="metasploit",
            source_session_id=session_id,
            extra={
                "via_exploit": target.extra.get("via_exploit", ""),
                "via_payload": target.extra.get("via_payload", ""),
            },
        )

        self._logger.info(
            "Imported Metasploit session %s as Winxploit session %s "
            "(host=%s, user=%s)",
            session_id,
            local_id,
            target.target_host,
            target.username,
        )
        return info

    async def export_session(
        self, winxploit_session: WinxploitSessionInfo
    ) -> str:
        """Export a Winxploit session by creating a Metasploit handler.

        Sets up a ``multi/handler`` in Metasploit configured to receive a
        reverse connection from the target.  Returns the Metasploit job ID
        for the handler.

        Parameters
        ----------
        winxploit_session:
            The Winxploit session descriptor to export.

        Returns
        -------
        str
            The Metasploit job identifier for the handler.
        """
        self._require_connection()

        payload = "windows/x64/meterpreter/reverse_tcp"
        if winxploit_session.arch == "x86":
            payload = "windows/meterpreter/reverse_tcp"

        # Use the bridge host as the LHOST fallback
        lhost = self._host
        lport = "4444"

        options: dict[str, str] = {
            "PAYLOAD": payload,
            "LHOST": lhost,
            "LPORT": lport,
            "ExitOnSession": "false",
        }

        result = await self.execute_module(
            module_type="exploit",
            module_name="multi/handler",
            options=options,
        )

        job_id = str(result.get("job_id", ""))
        self._logger.info(
            "Created multi/handler (job %s) for Winxploit session %s "
            "(payload=%s, lhost=%s, lport=%s)",
            job_id,
            winxploit_session.session_id,
            payload,
            lhost,
            lport,
        )
        return job_id

    # -- Command execution --------------------------------------------------

    async def execute_command(
        self,
        session_id: str,
        command: str,
        *,
        timeout: float | None = None,
    ) -> CommandResult:
        """Execute a command on a Meterpreter or shell session.

        For Meterpreter sessions, uses ``session.meterpreter_write`` /
        ``session.meterpreter_read``.  For shell sessions, uses
        ``session.shell_write`` / ``session.shell_read``.

        Parameters
        ----------
        session_id:
            Metasploit session ID.
        command:
            The command string to execute.
        timeout:
            Per-command timeout in seconds (defaults to instance timeout).

        Returns
        -------
        CommandResult
        """
        self._require_connection()
        timeout = timeout or self._timeout

        # Determine session type
        sessions = await self.list_sessions()
        target: C2Session | None = None
        for s in sessions:
            if s.session_id == session_id:
                target = s
                break

        if target is None:
            raise C2SessionNotFoundError(
                f"Session {session_id!r} not found"
            )

        start = time.monotonic()

        if target.session_type == SessionType.METERPRETER:
            output = await self._meterpreter_exec(
                session_id, command, timeout=timeout
            )
        else:
            output = await self._shell_exec(
                session_id, command, timeout=timeout
            )

        elapsed = (time.monotonic() - start) * 1000

        return CommandResult(
            stdout=output,
            stderr="",
            return_code=0,
            session_id=session_id,
            duration_ms=elapsed,
        )

    # -- Module execution ---------------------------------------------------

    async def execute_module(
        self,
        module_type: str,
        module_name: str,
        options: dict[str, str] | None = None,
        *,
        target_session: str | None = None,
    ) -> dict[str, Any]:
        """Execute a Metasploit module.

        Parameters
        ----------
        module_type:
            One of ``exploit``, ``auxiliary``, ``post``, ``payload``,
            ``encoder``, ``nop``.
        module_name:
            Fully qualified module path (e.g. ``multi/handler``).
        options:
            Module option dict (``RHOSTS``, ``LHOST``, etc.).
        target_session:
            If executing a post module, the session to run it against.

        Returns
        -------
        dict
            Raw RPC response containing ``job_id`` and/or ``uuid``.
        """
        self._require_connection()

        opts: dict[str, str] = dict(options) if options else {}
        if target_session is not None:
            opts["SESSION"] = target_session

        result: dict[str, Any] = await self._rpc_call(
            "module.execute",
            [module_type, module_name, opts],
        )

        if "error" in result:
            raise C2CommandError(
                f"Module execution failed ({module_type}/{module_name}): "
                f"{result.get('error_message', result.get('error'))}"
            )

        self._logger.info(
            "Executed module %s/%s (job_id=%s)",
            module_type,
            module_name,
            result.get("job_id", "N/A"),
        )
        return result

    async def list_exploits(self) -> list[str]:
        """Return the list of available exploit module names."""
        self._require_connection()
        resp = await self._rpc_call("module.exploits")
        return resp.get("modules", [])

    async def list_auxiliary(self) -> list[str]:
        """Return the list of available auxiliary module names."""
        self._require_connection()
        resp = await self._rpc_call("module.auxiliary")
        return resp.get("modules", [])

    async def list_post(self) -> list[str]:
        """Return the list of available post-exploitation module names."""
        self._require_connection()
        resp = await self._rpc_call("module.post")
        return resp.get("modules", [])

    async def get_module_info(
        self, module_type: str, module_name: str
    ) -> dict[str, Any]:
        """Retrieve detailed information about a specific module.

        Parameters
        ----------
        module_type:
            One of ``exploit``, ``auxiliary``, ``post``.
        module_name:
            Fully qualified module path.

        Returns
        -------
        dict
            Module metadata including ``name``, ``description``,
            ``authors``, ``references``, ``options``.
        """
        self._require_connection()
        return await self._rpc_call(
            "module.info", [module_type, module_name]
        )

    async def get_module_options(
        self, module_type: str, module_name: str
    ) -> dict[str, Any]:
        """List configurable options for a module.

        Returns a dict mapping option names to their metadata (type,
        required, default, description).
        """
        self._require_connection()
        return await self._rpc_call(
            "module.options", [module_type, module_name]
        )

    # -- Console interaction ------------------------------------------------

    async def console_create(self) -> str:
        """Create a new Metasploit console and return its ID."""
        self._require_connection()
        resp = await self._rpc_call("console.create")
        console_id = str(resp.get("id", ""))
        self._logger.debug("Created console %s", console_id)
        return console_id

    async def console_write(self, console_id: str, data: str) -> None:
        """Write data (a command) to an interactive console.

        A trailing newline is appended automatically if missing.
        """
        self._require_connection()
        if not data.endswith("\n"):
            data += "\n"
        await self._rpc_call("console.write", [console_id, data])

    async def console_read(self, console_id: str) -> str:
        """Read pending output from a console.

        Polls the console until it reports ``busy == false`` or the
        timeout expires, then returns the accumulated output.
        """
        self._require_connection()
        output_parts: list[str] = []
        deadline = time.monotonic() + self._timeout

        while time.monotonic() < deadline:
            resp = await self._rpc_call("console.read", [console_id])
            data = resp.get("data", "")
            if data:
                output_parts.append(data)
            if not resp.get("busy", False):
                break
            await asyncio.sleep(_READ_POLL_INTERVAL)

        return "".join(output_parts)

    async def console_destroy(self, console_id: str) -> None:
        """Destroy an interactive console."""
        self._require_connection()
        await self._rpc_call("console.destroy", [console_id])
        self._logger.debug("Destroyed console %s", console_id)

    # -- Jobs ---------------------------------------------------------------

    async def list_jobs(self) -> dict[str, Any]:
        """Return all active Metasploit jobs."""
        self._require_connection()
        return await self._rpc_call("job.list")

    async def stop_job(self, job_id: str) -> bool:
        """Stop a running Metasploit job.

        Returns ``True`` if the job was stopped successfully.
        """
        self._require_connection()
        resp = await self._rpc_call("job.stop", [job_id])
        return resp.get("result") == "success"

    # -- Internal RPC helpers -----------------------------------------------

    async def _rpc_call(
        self, method: str, params: list[Any] | None = None
    ) -> dict[str, Any]:
        """Perform a single msgpack-RPC call to msfrpcd.

        Parameters
        ----------
        method:
            RPC method name (e.g. ``auth.login``, ``session.list``).
        params:
            Positional parameters for the method.

        Returns
        -------
        dict
            Decoded response body.

        Raises
        ------
        C2ConnectionError
            If the HTTP request fails.
        C2BridgeError
            If the response cannot be decoded.
        """
        import aiohttp as _aiohttp
        import msgpack as _msgpack

        # Build the request body
        call_args: list[Any] = [method]
        if method != "auth.login" and self._token:
            call_args.append(self._token)
        if params:
            call_args.extend(params)

        body = _msgpack.packb(call_args, use_bin_type=True)

        if self._session is None or self._session.closed:
            raise C2ConnectionError(
                "HTTP session is closed. Call connect() first."
            )

        try:
            async with self._session.post(
                self._endpoint,
                data=body,
                headers={"Content-Type": "binary/message-pack"},
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise C2ConnectionError(
                        f"Metasploit RPC returned HTTP {resp.status}: {text}"
                    )
                raw = await resp.read()

        except _aiohttp.ClientError as exc:
            raise C2ConnectionError(
                f"Metasploit RPC request failed ({method}): {exc}"
            ) from exc

        try:
            decoded: dict[str, Any] = _msgpack.unpackb(
                raw, raw=False, strict_map_key=False
            )
        except Exception as exc:
            raise C2BridgeError(
                f"Failed to decode msgpack response from {method}: {exc}"
            ) from exc

        # Check for API-level errors
        if isinstance(decoded, dict) and decoded.get("error"):
            error_code = decoded.get("error_code", 0)
            error_msg = decoded.get("error_message", str(decoded.get("error")))
            if error_code == 401 or "token" in str(error_msg).lower():
                raise C2AuthenticationError(
                    f"Metasploit auth error on {method}: {error_msg}"
                )
            # Only raise for non-session-list errors
            if method not in ("session.list",):
                raise C2BridgeError(
                    f"Metasploit RPC error on {method}: {error_msg} "
                    f"(code {error_code})"
                )

        self._last_check = _utcnow()
        return decoded

    async def _meterpreter_exec(
        self, session_id: str, command: str, *, timeout: float = 30.0
    ) -> str:
        """Write a command to a Meterpreter session and read the output.

        Uses ``session.meterpreter_write`` followed by polling
        ``session.meterpreter_read``.
        """
        await self._rpc_call(
            "session.meterpreter_write", [session_id, command + "\n"]
        )

        output_parts: list[str] = []
        deadline = time.monotonic() + timeout

        # Allow a brief delay for the command to begin processing
        await asyncio.sleep(_READ_POLL_INTERVAL)

        while time.monotonic() < deadline:
            resp = await self._rpc_call(
                "session.meterpreter_read", [session_id]
            )
            data = resp.get("data", "")
            if data:
                output_parts.append(data)
                # Reset deadline on receiving data
                deadline = time.monotonic() + _READ_POLL_MAX_WAIT
            elif output_parts:
                # Already received some data and nothing new -- done
                break
            await asyncio.sleep(_READ_POLL_INTERVAL)

        return "".join(output_parts)

    async def _shell_exec(
        self, session_id: str, command: str, *, timeout: float = 30.0
    ) -> str:
        """Write a command to a shell session and read the output.

        Uses ``session.shell_write`` followed by polling
        ``session.shell_read``.
        """
        await self._rpc_call(
            "session.shell_write", [session_id, command + "\n"]
        )

        output_parts: list[str] = []
        deadline = time.monotonic() + timeout

        await asyncio.sleep(_READ_POLL_INTERVAL)

        while time.monotonic() < deadline:
            resp = await self._rpc_call(
                "session.shell_read", [session_id]
            )
            data = resp.get("data", "")
            if data:
                output_parts.append(data)
                deadline = time.monotonic() + _READ_POLL_MAX_WAIT
            elif output_parts:
                break
            await asyncio.sleep(_READ_POLL_INTERVAL)

        return "".join(output_parts)

    # -- Dunder helpers -----------------------------------------------------

    def __repr__(self) -> str:
        status = "connected" if self._connected else "disconnected"
        return (
            f"<MetasploitBridge "
            f"endpoint={self._endpoint!r} "
            f"user={self._username!r} "
            f"version={self._msf_version!r} "
            f"status={status}>"
        )
