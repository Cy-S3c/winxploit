"""
winxploit.session.session - Session object
==========================================

A :class:`Session` encapsulates a live connection to a single Windows
host.  It wraps a :class:`~winxploit.transport.base.BaseTransport`,
caches identity information (user context, integrity level, privileges,
OS version), and exposes high-level methods for command execution, file
transfer, and interactive shells.

The :class:`SessionManager` is the public entry-point for creating and
managing sessions; callers should not instantiate :class:`Session`
directly.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from winxploit.session.job import Job, JobManager
from winxploit.transport.base import (
    BaseTransport,
    CommandResult,
    TransportProtocol,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class SessionStatus(Enum):
    """Lifecycle states of a :class:`Session`."""

    ACTIVE = "active"
    IDLE = "idle"
    DEAD = "dead"
    CLOSED = "closed"


class IntegrityLevel(Enum):
    """Windows mandatory integrity levels."""

    UNTRUSTED = "Untrusted"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    SYSTEM = "System"


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

@dataclass
class Session:
    """Represents a live connection to a remote Windows host.

    Attributes
    ----------
    id:
        Globally unique session identifier.
    host:
        Target hostname or IP address.
    transport:
        The active transport backing this session.
    transport_protocol:
        Shorthand for the protocol enum of *transport*.
    credential_id:
        Foreign key into the credential store (may be ``None`` if the
        credential was supplied ad-hoc).
    user_context:
        Current Windows identity (e.g. ``"CORP\\\\admin"``).
    integrity_level:
        Mandatory integrity level of the access token.
    privileges:
        List of enabled token privileges (``SeDebugPrivilege``, ...).
    os_info:
        Cached OS information dict with keys ``name``, ``version``,
        ``build``, ``arch``.
    status:
        Current lifecycle state.
    created_at:
        Session creation timestamp (UTC).
    last_active:
        Timestamp of the last successful interaction.
    tags:
        Free-form string labels for grouping and filtering.
    jobs:
        References to background jobs running inside this session.
    """

    id: int = 0
    host: str = ""
    transport: BaseTransport | None = field(default=None, repr=False)
    transport_protocol: TransportProtocol = TransportProtocol.SMB
    credential_id: int | None = None
    user_context: str = ""
    integrity_level: str = IntegrityLevel.MEDIUM.value
    privileges: list[str] = field(default_factory=list)
    os_info: dict[str, Any] = field(default_factory=dict)
    status: SessionStatus = SessionStatus.ACTIVE
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_active: datetime = field(default_factory=lambda: datetime.now(UTC))
    tags: list[str] = field(default_factory=list)
    jobs: list[Job] = field(default_factory=list, repr=False)

    # Internal reference to the shared job manager.
    _job_manager: JobManager | None = field(default=None, repr=False, compare=False)

    # ------------------------------------------------------------------
    # Command execution
    # ------------------------------------------------------------------

    async def execute(
        self,
        command: str,
        *,
        timeout: int = 30,
    ) -> CommandResult:
        """Execute *command* using the session's primary transport.

        Parameters
        ----------
        command:
            Shell command string.
        timeout:
            Per-command timeout in seconds.
        """
        self._require_active()
        assert self.transport is not None

        result = await self.transport.execute(command, timeout=timeout)
        self.last_active = datetime.now(UTC)
        return result

    async def execute_ps(
        self,
        script: str,
        *,
        timeout: int = 30,
    ) -> CommandResult:
        """Execute a PowerShell script/one-liner."""
        self._require_active()
        assert self.transport is not None

        result = await self.transport.execute_ps(script, timeout=timeout)
        self.last_active = datetime.now(UTC)
        return result

    # ------------------------------------------------------------------
    # File transfer
    # ------------------------------------------------------------------

    async def upload(self, local_path: str, remote_path: str) -> bool:
        """Upload *local_path* to *remote_path* on the target."""
        self._require_active()
        assert self.transport is not None

        ok = await self.transport.upload(local_path, remote_path)
        if ok:
            self.last_active = datetime.now(UTC)
        return ok

    async def download(self, remote_path: str, local_path: str) -> bool:
        """Download *remote_path* from the target to *local_path*."""
        self._require_active()
        assert self.transport is not None

        ok = await self.transport.download(remote_path, local_path)
        if ok:
            self.last_active = datetime.now(UTC)
        return ok

    # ------------------------------------------------------------------
    # Interactive shell
    # ------------------------------------------------------------------

    async def interactive_shell(self) -> None:
        """Drop into an interactive shell (transport-dependent).

        Only supported by transports that advertise
        :attr:`TransportCapability.INTERACTIVE_SHELL`.
        """
        self._require_active()
        assert self.transport is not None

        from winxploit.transport.base import TransportCapability

        if TransportCapability.INTERACTIVE_SHELL not in self.transport.capabilities:
            logger.warning(
                "Interactive shell not supported by %s transport; "
                "falling back to pseudo-shell.",
                self.transport_protocol.value,
            )
            await self._pseudo_shell()
            return

        # SSH transport (and future ones) have a native interactive_shell().
        if hasattr(self.transport, "interactive_shell"):
            await self.transport.interactive_shell()  # type: ignore[attr-defined]
        else:
            await self._pseudo_shell()

    # ------------------------------------------------------------------
    # Information refresh
    # ------------------------------------------------------------------

    async def refresh_info(self) -> None:
        """Re-enumerate user context, integrity level, privileges, and OS info.

        This sends several commands over the session's transport and
        populates the corresponding attributes.
        """
        self._require_active()
        assert self.transport is not None

        # --- User context ---
        whoami_result = await self.transport.execute("whoami", timeout=10)
        if whoami_result.success:
            self.user_context = whoami_result.stdout.strip()

        # --- Integrity level ---
        il_result = await self.transport.execute("whoami /groups", timeout=10)
        if il_result.success:
            self.integrity_level = self._parse_integrity_level(il_result.stdout)

        # --- Privileges ---
        priv_result = await self.transport.execute("whoami /priv", timeout=10)
        if priv_result.success:
            self.privileges = self._parse_privileges(priv_result.stdout)

        # --- OS info ---
        os_result = await self.transport.execute(
            'systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"',
            timeout=15,
        )
        if os_result.success:
            self.os_info = self._parse_os_info(os_result.stdout)

        self.last_active = datetime.now(UTC)
        logger.info(
            "Session #%d refreshed: user=%s, integrity=%s, privs=%d, os=%s",
            self.id,
            self.user_context,
            self.integrity_level,
            len(self.privileges),
            self.os_info.get("name", "unknown"),
        )

    # ------------------------------------------------------------------
    # Health check
    # ------------------------------------------------------------------

    async def check_alive(self) -> bool:
        """Probe the underlying transport and update :attr:`status`."""
        if self.transport is None:
            self.status = SessionStatus.DEAD
            return False

        alive = await self.transport.is_alive()
        if alive:
            if self.status == SessionStatus.DEAD:
                self.status = SessionStatus.ACTIVE
            return True
        else:
            self.status = SessionStatus.DEAD
            return False

    # ------------------------------------------------------------------
    # Session close
    # ------------------------------------------------------------------

    async def close(self) -> None:
        """Gracefully close the session, cancel jobs, and disconnect transport."""
        if self.status == SessionStatus.CLOSED:
            return

        # Cancel running jobs.
        if self._job_manager is not None:
            await self._job_manager.cancel_session_jobs(self.id)

        if self.transport is not None:
            try:
                await self.transport.disconnect()
            except Exception as exc:
                logger.warning("Error disconnecting session #%d: %s", self.id, exc)

        self.status = SessionStatus.CLOSED
        logger.info("Session #%d closed.", self.id)

    # ------------------------------------------------------------------
    # Session upgrade
    # ------------------------------------------------------------------

    async def upgrade_integrity(self, new_level: str) -> None:
        """Record an integrity-level upgrade (e.g. after successful privesc).

        This does *not* perform the escalation itself -- that is the
        responsibility of the calling module.  It merely refreshes the
        session metadata to reflect the new context.
        """
        old = self.integrity_level
        self.integrity_level = new_level
        await self.refresh_info()
        logger.info(
            "Session #%d integrity upgraded: %s -> %s",
            self.id,
            old,
            self.integrity_level,
        )

    # ------------------------------------------------------------------
    # Job helpers
    # ------------------------------------------------------------------

    async def run_background(
        self,
        name: str,
        coro: Any,
        *,
        module_name: str | None = None,
    ) -> Job:
        """Create a background job bound to this session."""
        if self._job_manager is None:
            raise RuntimeError("No JobManager attached to this session.")

        job = await self._job_manager.create_job(
            session_id=self.id,
            name=name,
            coro=coro,
            module_name=module_name,
        )
        self.jobs.append(job)
        return job

    # ==================================================================
    # Internal helpers
    # ==================================================================

    def _require_active(self) -> None:
        if self.status in {SessionStatus.DEAD, SessionStatus.CLOSED}:
            raise RuntimeError(
                f"Session #{self.id} is {self.status.value}; cannot execute commands."
            )
        if self.transport is None:
            raise RuntimeError(f"Session #{self.id} has no transport attached.")

    async def _pseudo_shell(self) -> None:
        """Simple read-exec-print loop for transports without interactive shell."""
        import sys

        print(f"[*] Pseudo-shell on session #{self.id} ({self.host})")
        print("[*] Type 'exit' or 'quit' to return.\n")

        while True:
            try:
                line = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: input(f"({self.host})> "),
                )
            except (EOFError, KeyboardInterrupt):
                break

            line = line.strip()
            if not line:
                continue
            if line.lower() in {"exit", "quit"}:
                break

            try:
                result = await self.execute(line, timeout=30)
                if result.stdout:
                    print(result.stdout)
                if result.stderr:
                    print(result.stderr, file=sys.stderr)
            except Exception as exc:
                print(f"[!] Error: {exc}", file=sys.stderr)

    # ------------------------------------------------------------------
    # Parsing utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_integrity_level(groups_output: str) -> str:
        """Extract the mandatory integrity level from ``whoami /groups`` output."""
        output_lower = groups_output.lower()

        if "system mandatory level" in output_lower:
            return IntegrityLevel.SYSTEM.value
        if "high mandatory level" in output_lower:
            return IntegrityLevel.HIGH.value
        if "medium mandatory level" in output_lower:
            return IntegrityLevel.MEDIUM.value
        if "low mandatory level" in output_lower:
            return IntegrityLevel.LOW.value
        if "untrusted mandatory level" in output_lower:
            return IntegrityLevel.UNTRUSTED.value

        return IntegrityLevel.MEDIUM.value  # default assumption

    @staticmethod
    def _parse_privileges(priv_output: str) -> list[str]:
        """Extract enabled privilege names from ``whoami /priv`` output."""
        privs: list[str] = []
        for line in priv_output.splitlines():
            line = line.strip()
            # Lines look like:  SeDebugPrivilege  ...  Enabled
            if line.startswith("Se") and ("Enabled" in line or "enabled" in line.lower()):
                token = line.split()[0]
                privs.append(token)
        return privs

    @staticmethod
    def _parse_os_info(sysinfo_output: str) -> dict[str, Any]:
        """Extract OS metadata from a filtered ``systeminfo`` output."""
        info: dict[str, Any] = {}
        for line in sysinfo_output.splitlines():
            line = line.strip()
            if line.lower().startswith("os name"):
                _, _, value = line.partition(":")
                info["name"] = value.strip()
            elif line.lower().startswith("os version"):
                _, _, value = line.partition(":")
                info["version"] = value.strip()
                # Try to extract the build number.
                m = re.search(r"(\d+\.\d+\.\d+)", value)
                if m:
                    info["build"] = m.group(1)
            elif line.lower().startswith("system type"):
                _, _, value = line.partition(":")
                info["arch"] = value.strip()
        return info

    # ------------------------------------------------------------------
    # Dunder
    # ------------------------------------------------------------------

    def __str__(self) -> str:
        return (
            f"Session#{self.id} "
            f"[{self.status.value}] "
            f"{self.user_context}@{self.host} "
            f"via {self.transport_protocol.value} "
            f"({self.integrity_level})"
        )
