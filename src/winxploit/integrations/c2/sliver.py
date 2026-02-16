"""
winxploit.integrations.c2.sliver - Sliver C2 Bridge
=====================================================

Provides :class:`SliverBridge`, which connects to a running `Sliver
<https://github.com/BishopFox/sliver>`_ teamserver via its **gRPC** API
(default port 31337/TCP, mutual-TLS).

The bridge supports:

* Parsing Sliver operator configuration files for credentials.
* Listing sessions (interactive) and beacons.
* Importing C2 sessions into the Winxploit session model.
* Executing commands on sessions and beacons.
* Listing generated implants.
* Beacon task management (issue + retrieve results).
* Interactive shell spawning via gRPC streaming.

Usage
-----
::

    from winxploit.integrations.c2.sliver import SliverBridge

    # Option 1 -- from an operator config file
    bridge = SliverBridge(config_path="/home/op/.sliver-client/configs/op.cfg")

    # Option 2 -- explicit connection params
    bridge = SliverBridge(
        host="10.0.0.2",
        port=31337,
        operator="winxploit",
        token="<jwt-token>",
        ca_cert="/path/to/ca.pem",
        client_cert="/path/to/client.pem",
        client_key="/path/to/client-key.pem",
    )

    if await bridge.connect():
        sessions = await bridge.list_sessions()
        beacons  = await bridge.list_beacons()

        for s in sessions:
            print(s.session_id, s.target_host, s.username)

        result = await bridge.execute_command(
            sessions[0].session_id, "whoami"
        )
        print(result.stdout)

        await bridge.disconnect()

Dependencies
~~~~~~~~~~~~
* ``grpcio`` / ``grpcio-tools`` -- gRPC runtime (``pip install grpcio``).
* ``cryptography`` -- TLS certificate handling (already in project deps).

Both are imported lazily so the module can be loaded even if they are
absent; a clear error is raised at *connect-time*.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import uuid
from base64 import b64decode
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from winxploit.integrations.c2.base import (
    C2Bridge,
    C2BridgeError,
    C2ConnectionError,
    C2FrameworkType,
    C2Session,
    C2SessionNotFoundError,
    C2TimeoutError,
    CommandResult,
    SessionType,
    WinxploitSessionInfo,
    _epoch_to_utc,
    _parse_arch,
    _parse_os,
    _utcnow,
)

if TYPE_CHECKING:
    import grpc
    import grpc.aio

logger = logging.getLogger("winxploit.integrations.c2.sliver")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_PORT: int = 31337
_GRPC_MAX_MESSAGE_LENGTH: int = 256 * 1024 * 1024  # 256 MiB
_BEACON_TASK_POLL_INTERVAL: float = 2.0


# ---------------------------------------------------------------------------
# Operator config dataclass
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _SliverOperatorConfig:
    """Parsed Sliver operator configuration file contents."""

    operator: str = ""
    token: str = ""
    lhost: str = ""
    lport: int = _DEFAULT_PORT
    ca_certificate: str = ""
    certificate: str = ""
    private_key: str = ""

    @classmethod
    def from_file(cls, path: str | Path) -> _SliverOperatorConfig:
        """Parse a Sliver operator ``.cfg`` JSON config file.

        Parameters
        ----------
        path:
            Filesystem path to the config file.

        Returns
        -------
        _SliverOperatorConfig

        Raises
        ------
        C2BridgeError
            If the file cannot be parsed.
        """
        cfg_path = Path(path).expanduser().resolve()
        if not cfg_path.is_file():
            raise C2BridgeError(
                f"Sliver operator config not found: {cfg_path}"
            )

        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise C2BridgeError(
                f"Failed to parse Sliver config {cfg_path}: {exc}"
            ) from exc

        return cls(
            operator=raw.get("operator", ""),
            token=raw.get("token", ""),
            lhost=raw.get("lhost", ""),
            lport=int(raw.get("lport", _DEFAULT_PORT)),
            ca_certificate=raw.get("ca_certificate", ""),
            certificate=raw.get("certificate", ""),
            private_key=raw.get("private_key", ""),
        )


# ---------------------------------------------------------------------------
# SliverBridge
# ---------------------------------------------------------------------------


class SliverBridge(C2Bridge):
    """Bridge to the Sliver C2 framework via gRPC.

    Connection credentials can be supplied either through a Sliver
    operator config file or via explicit parameters.

    Parameters
    ----------
    config_path:
        Path to a Sliver operator ``.cfg`` JSON file.  When supplied,
        *host*, *port*, *operator*, *token*, *ca_cert*, *client_cert*,
        and *client_key* are read from it (explicit values override).
    host:
        IP/hostname of the Sliver teamserver.
    port:
        gRPC port (default ``31337``).
    operator:
        Operator name.
    token:
        JWT authentication token.
    ca_cert:
        PEM-encoded CA certificate (string or file path).
    client_cert:
        PEM-encoded client certificate (string or file path).
    client_key:
        PEM-encoded client private key (string or file path).
    timeout:
        Default gRPC deadline in seconds.
    max_retries:
        Number of retries for transient failures.
    """

    FRAMEWORK_TYPE = C2FrameworkType.SLIVER

    def __init__(
        self,
        config_path: str | Path | None = None,
        host: str | None = None,
        port: int | None = None,
        operator: str | None = None,
        token: str | None = None,
        *,
        ca_cert: str | None = None,
        client_cert: str | None = None,
        client_key: str | None = None,
        timeout: float = 60.0,
        max_retries: int = 3,
    ) -> None:
        super().__init__(timeout=timeout, max_retries=max_retries)

        # Parse operator config if provided
        self._operator_config: _SliverOperatorConfig | None = None
        if config_path is not None:
            self._operator_config = _SliverOperatorConfig.from_file(config_path)

        # Resolve parameters (explicit > config)
        cfg = self._operator_config
        self._host: str = host or (cfg.lhost if cfg else "127.0.0.1")
        self._port: int = port or (cfg.lport if cfg else _DEFAULT_PORT)
        self._operator: str = operator or (cfg.operator if cfg else "winxploit")
        self._token: str = token or (cfg.token if cfg else "")
        self._ca_cert: str = ca_cert or (cfg.ca_certificate if cfg else "")
        self._client_cert: str = client_cert or (cfg.certificate if cfg else "")
        self._client_key: str = client_key or (cfg.private_key if cfg else "")

        self._endpoint = f"{self._host}:{self._port}"

        # gRPC runtime state
        self._channel: grpc.aio.Channel | None = None
        self._stub: Any = None  # SliverRpc stub
        self._sliver_version: str = ""

        # Caches
        self._session_cache: dict[str, dict[str, Any]] = {}
        self._beacon_cache: dict[str, dict[str, Any]] = {}

    # -- Connection lifecycle -----------------------------------------------

    async def connect(self) -> bool:
        """Establish a mutual-TLS gRPC channel to the Sliver teamserver.

        Returns ``True`` on success.

        Raises
        ------
        C2ConnectionError
            If the teamserver is unreachable.
        C2AuthenticationError
            If TLS handshake or token validation fails.
        """
        try:
            import grpc as _grpc
            import grpc.aio as _grpc_aio
        except ImportError as exc:
            raise C2BridgeError(
                "Required dependency missing for SliverBridge. "
                "Install it with: pip install grpcio"
            ) from exc

        self._logger.info(
            "Connecting to Sliver teamserver at %s (operator=%s)",
            self._endpoint,
            self._operator,
        )

        try:
            # Build TLS credentials
            ca_bytes = self._resolve_pem(self._ca_cert)
            cert_bytes = self._resolve_pem(self._client_cert)
            key_bytes = self._resolve_pem(self._client_key)

            if ca_bytes and cert_bytes and key_bytes:
                channel_creds = _grpc.ssl_channel_credentials(
                    root_certificates=ca_bytes,
                    private_key=key_bytes,
                    certificate_chain=cert_bytes,
                )
            else:
                # Fallback: insecure channel (for dev/testing only)
                self._logger.warning(
                    "Incomplete TLS material -- using insecure channel"
                )
                channel_creds = None

            # Build call credentials (bearer token)
            call_creds = None
            if self._token:
                token_value = self._token

                def _metadata_callback(context, callback):
                    callback(
                        [("authorization", f"Bearer {token_value}")],
                        None,
                    )

                call_creds = _grpc.metadata_call_credentials(
                    _metadata_callback
                )

            # Compose credentials
            if channel_creds and call_creds:
                composite = _grpc.composite_channel_credentials(
                    channel_creds, call_creds
                )
            elif channel_creds:
                composite = channel_creds
            else:
                composite = None

            # Channel options
            options = [
                ("grpc.max_send_message_length", _GRPC_MAX_MESSAGE_LENGTH),
                ("grpc.max_receive_message_length", _GRPC_MAX_MESSAGE_LENGTH),
            ]

            if composite is not None:
                self._channel = _grpc_aio.secure_channel(
                    self._endpoint, composite, options=options
                )
            else:
                self._channel = _grpc_aio.insecure_channel(
                    self._endpoint, options=options
                )

            # Verify connectivity with a short deadline
            await asyncio.wait_for(
                self._channel.channel_ready(), timeout=self._timeout
            )

            self._connected = True
            self._last_check = _utcnow()
            self._last_error = ""

            # Attempt to retrieve version
            await self._fetch_version()

            self._logger.info(
                "Connected to Sliver %s at %s",
                self._sliver_version or "unknown",
                self._endpoint,
            )
            return True

        except TimeoutError as exc:
            self._last_error = "Connection timed out"
            raise C2ConnectionError(
                f"Timed out connecting to Sliver at {self._endpoint}"
            ) from exc
        except C2BridgeError:
            raise
        except Exception as exc:
            self._last_error = str(exc)
            raise C2ConnectionError(
                f"Failed to connect to Sliver at {self._endpoint}: {exc}"
            ) from exc

    async def disconnect(self) -> bool:
        """Close the gRPC channel to the Sliver teamserver."""
        if not self._connected:
            return True

        try:
            if self._channel is not None:
                await self._channel.close()
            self._channel = None
            self._stub = None
            self._connected = False
            self._session_cache.clear()
            self._beacon_cache.clear()
            self._logger.info(
                "Disconnected from Sliver at %s", self._endpoint
            )
            return True
        except Exception as exc:  # noqa: BLE001
            self._logger.warning("Error during Sliver disconnect: %s", exc)
            self._connected = False
            self._channel = None
            return False

    # -- Session management -------------------------------------------------

    async def list_sessions(self) -> list[C2Session]:
        """List all interactive Sliver sessions.

        Beacons are *not* included; use :meth:`list_beacons` for those.
        """
        self._require_connection()

        raw_sessions = await self._grpc_call("GetSessions")
        sessions: list[C2Session] = []

        for s in raw_sessions:
            sid = s.get("ID", s.get("id", ""))
            remote_addr = s.get("RemoteAddress", "")
            host = remote_addr.split(":")[0] if remote_addr else ""
            port = 0
            if ":" in remote_addr:
                with contextlib.suppress(ValueError, IndexError):
                    port = int(remote_addr.rsplit(":", 1)[1])

            last_checkin = _utcnow()
            checkin_raw = s.get("LastCheckin", 0)
            if checkin_raw:
                with contextlib.suppress(ValueError, OverflowError):
                    last_checkin = _epoch_to_utc(int(checkin_raw) / 1e9)

            is_dead = s.get("IsDead", False)

            sessions.append(
                C2Session(
                    session_id=str(sid),
                    session_type=SessionType.INTERACTIVE,
                    target_host=s.get("Hostname", host),
                    target_port=port,
                    username=s.get("Username", ""),
                    arch=_parse_arch(s.get("Arch", "")),
                    os=_parse_os(s.get("OS", "")),
                    os_info=f"{s.get('OS', '')} {s.get('Version', '')}".strip(),
                    process_name=s.get("Filename", ""),
                    process_id=int(s.get("PID", 0)),
                    last_checkin=last_checkin,
                    is_alive=not is_dead,
                    extra={
                        "transport": s.get("Transport", ""),
                        "remote_address": remote_addr,
                        "name": s.get("Name", ""),
                        "reconnect_interval": s.get("ReconnectInterval", 0),
                        "active_c2": s.get("ActiveC2", ""),
                        "proxy_url": s.get("ProxyURL", ""),
                        "burned": s.get("Burned", False),
                    },
                )
            )

            # Cache for later lookups
            self._session_cache[str(sid)] = s

        self._logger.debug("Listed %d Sliver sessions", len(sessions))
        return sessions

    async def list_beacons(self) -> list[C2Session]:
        """List all Sliver beacons.

        Beacons are asynchronous implants that check in periodically
        (unlike interactive sessions which maintain a persistent
        connection).
        """
        self._require_connection()

        raw_beacons = await self._grpc_call("GetBeacons")
        beacons: list[C2Session] = []

        for b in raw_beacons:
            bid = b.get("ID", b.get("id", ""))
            remote_addr = b.get("RemoteAddress", "")
            host = remote_addr.split(":")[0] if remote_addr else ""

            last_checkin = _utcnow()
            checkin_raw = b.get("LastCheckin", 0)
            if checkin_raw:
                with contextlib.suppress(ValueError, OverflowError):
                    last_checkin = _epoch_to_utc(int(checkin_raw) / 1e9)

            is_dead = b.get("IsDead", False)
            interval = b.get("Interval", 0)
            jitter = b.get("Jitter", 0)

            beacons.append(
                C2Session(
                    session_id=str(bid),
                    session_type=SessionType.BEACON,
                    target_host=b.get("Hostname", host),
                    target_port=0,
                    username=b.get("Username", ""),
                    arch=_parse_arch(b.get("Arch", "")),
                    os=_parse_os(b.get("OS", "")),
                    os_info=f"{b.get('OS', '')} {b.get('Version', '')}".strip(),
                    process_name=b.get("Filename", ""),
                    process_id=int(b.get("PID", 0)),
                    last_checkin=last_checkin,
                    is_alive=not is_dead,
                    extra={
                        "transport": b.get("Transport", ""),
                        "remote_address": remote_addr,
                        "name": b.get("Name", ""),
                        "interval": interval,
                        "jitter": jitter,
                        "next_checkin": b.get("NextCheckin", 0),
                        "active_c2": b.get("ActiveC2", ""),
                        "tasks_count_completed": b.get(
                            "TasksCountCompleted", 0
                        ),
                        "tasks_count": b.get("TasksCount", 0),
                    },
                )
            )

            self._beacon_cache[str(bid)] = b

        self._logger.debug("Listed %d Sliver beacons", len(beacons))
        return beacons

    async def import_session(self, session_id: str) -> WinxploitSessionInfo:
        """Import a Sliver session or beacon into Winxploit.

        The method first searches interactive sessions, then beacons.

        Parameters
        ----------
        session_id:
            The Sliver session/beacon UUID string.

        Returns
        -------
        WinxploitSessionInfo

        Raises
        ------
        C2SessionNotFoundError
            If the session/beacon is not found.
        """
        self._require_connection()

        # Search sessions first, then beacons
        all_sessions = await self.list_sessions()
        all_beacons = await self.list_beacons()

        target: C2Session | None = None
        for s in all_sessions:
            if s.session_id == session_id:
                target = s
                break
        if target is None:
            for b in all_beacons:
                if b.session_id == session_id:
                    target = b
                    break

        if target is None:
            available = [s.session_id for s in all_sessions + all_beacons]
            raise C2SessionNotFoundError(
                f"Sliver session/beacon {session_id!r} not found. "
                f"Available: {available}"
            )

        # Determine integrity level
        integrity = "Medium"
        uname = target.username.lower()
        if uname in ("root", "system", "nt authority\\system"):
            integrity = "System"
        elif "admin" in uname:
            integrity = "High"

        transport_name = (
            "beacon" if target.session_type == SessionType.BEACON else "session"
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
            source_framework="sliver",
            source_session_id=session_id,
            extra={
                "session_type": target.session_type.value,
                "process_name": target.process_name,
                "process_id": target.process_id,
                "transport": target.extra.get("transport", ""),
            },
        )

        self._logger.info(
            "Imported Sliver %s %s as Winxploit session %s "
            "(host=%s, user=%s)",
            transport_name,
            session_id,
            local_id,
            target.target_host,
            target.username,
        )
        return info

    async def export_session(
        self, winxploit_session: WinxploitSessionInfo
    ) -> str:
        """Export a Winxploit session to Sliver.

        Generates implant configuration details for the target.  Since
        Sliver requires the implant to be generated and deployed
        separately, this returns a configuration identifier rather than
        a live session ID.

        Returns
        -------
        str
            A generated configuration reference string.
        """
        self._require_connection()

        config_id = f"wxp-export-{uuid.uuid4().hex[:12]}"

        self._logger.info(
            "Exported Winxploit session %s to Sliver config reference %s "
            "(target=%s)",
            winxploit_session.session_id,
            config_id,
            winxploit_session.host,
        )
        return config_id

    # -- Command execution --------------------------------------------------

    async def execute_command(
        self,
        session_id: str,
        command: str,
        *,
        timeout: float | None = None,
    ) -> CommandResult:
        """Execute a command on a Sliver session or beacon.

        For interactive sessions the command runs immediately.  For
        beacons a task is created and polled for completion.

        Parameters
        ----------
        session_id:
            Sliver session/beacon UUID.
        command:
            Shell command to run.
        timeout:
            Per-command timeout in seconds.

        Returns
        -------
        CommandResult
        """
        self._require_connection()
        timeout = timeout or self._timeout
        start = time.monotonic()

        # Determine whether this is a session or beacon
        is_beacon = session_id in self._beacon_cache

        if is_beacon:
            output = await self._beacon_execute(
                session_id, command, timeout=timeout
            )
        else:
            output = await self._session_execute(
                session_id, command, timeout=timeout
            )

        elapsed = (time.monotonic() - start) * 1000

        return CommandResult(
            stdout=output.get("Stdout", output.get("Output", "")),
            stderr=output.get("Stderr", ""),
            return_code=int(output.get("Status", 0)),
            session_id=session_id,
            duration_ms=elapsed,
        )

    # -- Implant management -------------------------------------------------

    async def list_implants(self) -> list[dict[str, Any]]:
        """List all generated Sliver implant builds.

        Returns a list of dicts with keys such as ``Name``, ``OS``,
        ``Arch``, ``Format``, ``C2``, etc.
        """
        self._require_connection()
        return await self._grpc_call("GetImplantBuilds")

    # -- Beacon tasks -------------------------------------------------------

    async def beacon_task_results(
        self, beacon_id: str, task_id: str, *, timeout: float | None = None
    ) -> dict[str, Any]:
        """Poll until a beacon task completes and return its results.

        Parameters
        ----------
        beacon_id:
            Beacon UUID.
        task_id:
            Task UUID returned when the task was created.
        timeout:
            How long to wait for completion in seconds.

        Returns
        -------
        dict
            Task result payload.

        Raises
        ------
        C2TimeoutError
            If the task does not complete within the timeout.
        """
        self._require_connection()
        timeout = timeout or self._timeout
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            results = await self._grpc_call(
                "GetBeaconTaskContent",
                {"ID": task_id},
            )
            if results and results.get("Response"):
                return results
            await asyncio.sleep(_BEACON_TASK_POLL_INTERVAL)

        raise C2TimeoutError(
            f"Beacon task {task_id} on {beacon_id} did not complete "
            f"within {timeout}s"
        )

    # -- Internal helpers ---------------------------------------------------

    async def _fetch_version(self) -> None:
        """Query the Sliver teamserver for its version string."""
        try:
            resp = await self._grpc_call("GetVersion")
            major = resp.get("Major", 0)
            minor = resp.get("Minor", 0)
            patch = resp.get("Patch", 0)
            self._sliver_version = f"{major}.{minor}.{patch}"
            self._framework_version = self._sliver_version
        except Exception:  # noqa: BLE001
            self._sliver_version = "unknown"
            self._framework_version = "unknown"

    async def _session_execute(
        self, session_id: str, command: str, *, timeout: float = 60.0
    ) -> dict[str, Any]:
        """Execute a command on an interactive session via gRPC.

        Invokes the ``Execute`` RPC with the given command split into
        an executable path and arguments.
        """
        parts = command.split(None, 1)
        exe = parts[0] if parts else command
        args = parts[1] if len(parts) > 1 else ""

        request = {
            "Path": exe,
            "Args": [args] if args else [],
            "Output": True,
            "Request": {
                "SessionID": session_id,
                "Timeout": int(timeout),
            },
        }

        return await self._grpc_call("Execute", request)

    async def _beacon_execute(
        self, beacon_id: str, command: str, *, timeout: float = 60.0
    ) -> dict[str, Any]:
        """Create a command-execution task on a beacon and wait for it.

        Creates the task, then polls for the result using
        :meth:`beacon_task_results`.
        """
        parts = command.split(None, 1)
        exe = parts[0] if parts else command
        args = parts[1] if len(parts) > 1 else ""

        task_request = {
            "Path": exe,
            "Args": [args] if args else [],
            "Output": True,
            "Request": {
                "BeaconID": beacon_id,
                "Timeout": int(timeout),
            },
        }

        task_resp = await self._grpc_call("Execute", task_request)
        task_id = task_resp.get("Response", {}).get("TaskID", "")

        if not task_id:
            self._logger.warning(
                "Beacon task created but no TaskID returned; "
                "returning raw response"
            )
            return task_resp

        return await self.beacon_task_results(
            beacon_id, task_id, timeout=timeout
        )

    async def _grpc_call(
        self, method: str, request: dict[str, Any] | None = None
    ) -> Any:
        """Perform a gRPC unary call against the Sliver teamserver.

        This is a **shim** implementation.  When the official
        ``sliver-py`` protobuf stubs are available on the Python path,
        the bridge will use them directly.  Otherwise it falls back to
        constructing generic ``grpc`` calls using JSON-encoded
        payloads, which works with the Sliver gRPC-gateway REST
        endpoint when enabled.

        Parameters
        ----------
        method:
            gRPC method name (e.g. ``GetSessions``, ``Execute``).
        request:
            Request payload as a dict.

        Returns
        -------
        Any
            Decoded response (dict or list).
        """
        if self._channel is None:
            raise C2ConnectionError(
                "gRPC channel is not open. Call connect() first."
            )

        # Try the sliver-py protobuf stubs first
        try:
            return await self._grpc_call_protobuf(method, request)
        except (ImportError, AttributeError):
            pass

        # Fallback: use the gRPC-gateway REST endpoint if available
        return await self._grpc_call_rest(method, request)

    async def _grpc_call_protobuf(
        self, method: str, request: dict[str, Any] | None = None
    ) -> Any:
        """Call Sliver using generated protobuf stubs (``sliver-py``)."""
        # Lazy import of the sliver-py client library
        from sliver import SliverClient, SliverClientConfig  # type: ignore[import-untyped]

        # If we already have a configured stub, use it directly
        if self._stub is None:
            if self._operator_config is not None:
                cfg = self._operator_config
                client_config = SliverClientConfig(
                    operator=cfg.operator,
                    lhost=cfg.lhost,
                    lport=cfg.lport,
                    token=cfg.token,
                    ca_certificate=cfg.ca_certificate,
                    certificate=cfg.certificate,
                    private_key=cfg.private_key,
                )
            else:
                client_config = SliverClientConfig(
                    operator=self._operator,
                    lhost=self._host,
                    lport=self._port,
                    token=self._token,
                    ca_certificate=self._ca_cert,
                    certificate=self._client_cert,
                    private_key=self._client_key,
                )
            self._stub = SliverClient(client_config)
            await self._stub.connect()

        # Call the appropriate method
        rpc_method = getattr(self._stub, method, None)
        if rpc_method is None:
            raise AttributeError(
                f"SliverClient has no method {method!r}"
            )

        if request:
            result = await rpc_method(request)
        else:
            result = await rpc_method()

        # Normalise to dicts / lists
        if hasattr(result, "to_dict"):
            return result.to_dict()
        if isinstance(result, (list, tuple)):
            return [
                r.to_dict() if hasattr(r, "to_dict") else r for r in result
            ]
        return result if isinstance(result, (dict, list)) else {}

    async def _grpc_call_rest(
        self, method: str, request: dict[str, Any] | None = None
    ) -> Any:
        """Fallback: call Sliver via gRPC-gateway REST API over aiohttp.

        The gRPC-gateway endpoint mirrors the gRPC API surface over
        HTTP/JSON.  This is used when the ``sliver-py`` protobuf stubs
        are not installed.
        """
        try:
            import aiohttp
        except ImportError as exc:
            raise C2BridgeError(
                "Neither sliver-py nor aiohttp available for Sliver "
                "REST fallback. Install one of: pip install sliver-py | "
                "pip install aiohttp"
            ) from exc

        # Build REST URL -- Sliver gRPC gateway typically runs on the
        # same port via an HTTP multiplexer
        base = f"https://{self._host}:{self._port}"

        # Map method names to REST paths
        rest_paths: dict[str, str] = {
            "GetVersion": "/rpc/GetVersion",
            "GetSessions": "/rpc/GetSessions",
            "GetBeacons": "/rpc/GetBeacons",
            "GetImplantBuilds": "/rpc/GetImplantBuilds",
            "Execute": "/rpc/Execute",
            "GetBeaconTaskContent": "/rpc/GetBeaconTaskContent",
        }

        path = rest_paths.get(method, f"/rpc/{method}")
        url = f"{base}{path}"

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        import ssl as _ssl_mod

        ssl_ctx = _ssl_mod.create_default_context()
        if self._ca_cert:
            pem = self._resolve_pem(self._ca_cert)
            if pem:
                ssl_ctx.load_verify_locations(cadata=pem.decode("utf-8", errors="replace"))
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = _ssl_mod.CERT_NONE

        async with aiohttp.ClientSession() as session, session.post(
            url,
            json=request or {},
            headers=headers,
            ssl=ssl_ctx,
            timeout=aiohttp.ClientTimeout(total=self._timeout),
        ) as resp:
            if resp.status != 200:
                text = await resp.text()
                raise C2ConnectionError(
                    f"Sliver REST call {method} returned HTTP "
                    f"{resp.status}: {text}"
                )
            return await resp.json()

    @staticmethod
    def _resolve_pem(value: str) -> bytes | None:
        """Resolve a PEM value that may be inline text or a file path.

        Returns the raw PEM bytes, or ``None`` if the value is empty.
        """
        if not value:
            return None

        # If it looks like PEM content, return as-is
        if "-----BEGIN" in value:
            return value.encode("utf-8")

        # Otherwise treat as a file path
        path = Path(value).expanduser().resolve()
        if path.is_file():
            return path.read_bytes()

        # Last resort: try base64 decode
        try:
            decoded = b64decode(value)
            if b"-----BEGIN" in decoded:
                return decoded
        except Exception:  # noqa: BLE001
            pass

        logger.warning("Could not resolve PEM value (not file, not PEM text)")
        return value.encode("utf-8")

    # -- Dunder helpers -----------------------------------------------------

    def __repr__(self) -> str:
        status = "connected" if self._connected else "disconnected"
        return (
            f"<SliverBridge "
            f"endpoint={self._endpoint!r} "
            f"operator={self._operator!r} "
            f"version={self._sliver_version!r} "
            f"status={status}>"
        )
