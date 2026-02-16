"""
winxploit.opsec.cleanup_engine - Automated Artifact Cleanup Engine
==================================================================

Provides an asynchronous cleanup engine that systematically removes
artifacts left on target systems during an engagement.  The engine
reads pending artifacts from the :class:`ArtifactRegistry`, executes
cleanup commands through active sessions, verifies removal, and
updates artifact status accordingly.

Cleanup is performed in a strict priority order to avoid dependency
issues: persistent mechanisms (WMI subscriptions, scheduled tasks,
services) are removed before their associated files.

Usage::

    from winxploit.opsec.artifact_registry import ArtifactRegistry
    from winxploit.opsec.cleanup_engine import CleanupEngine

    engine = CleanupEngine(registry)
    result = await engine.cleanup_host("10.0.0.5", session)
    print(f"Cleaned {result.cleaned}/{result.total_artifacts}")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final

from winxploit.core.module_result import (
    ArtifactType,
    CleanupStatus,
)
from winxploit.opsec.artifact_registry import ArtifactRegistry, TrackedArtifact

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Priority ordering for cleanup -- higher priority items are cleaned first.
# Persistent mechanisms must be removed before their supporting files.
_CLEANUP_PRIORITY: Final[dict[str, int]] = {
    str(ArtifactType.WMI_SUBSCRIPTION): 0,
    str(ArtifactType.SCHEDULED_TASK): 1,
    str(ArtifactType.SERVICE): 2,
    str(ArtifactType.FIREWALL_RULE): 3,
    str(ArtifactType.REGISTRY): 4,
    str(ArtifactType.NAMED_PIPE): 5,
    str(ArtifactType.USER): 6,
    str(ArtifactType.FILE): 7,
}

# Default priority for unknown artifact types.
_DEFAULT_PRIORITY: Final[int] = 99

# Maximum number of retry attempts for a single artifact cleanup.
_MAX_RETRY_ATTEMPTS: Final[int] = 3

# Timeout in seconds for individual cleanup commands.
_CLEANUP_COMMAND_TIMEOUT: Final[int] = 30

# Timeout in seconds for verification commands.
_VERIFY_COMMAND_TIMEOUT: Final[int] = 15

# Delay in seconds between cleanup attempts on retry.
_RETRY_DELAY: Final[float] = 1.0


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class CleanupAttempt:
    """Records the outcome of a single artifact cleanup attempt.

    Attributes
    ----------
    artifact_id:
        UUID of the artifact that was targeted.
    success:
        Whether the cleanup command executed successfully.
    error:
        Error message if the attempt failed, or ``None``.
    verified:
        Whether post-cleanup verification confirmed removal.
    duration_ms:
        Time taken for the attempt in milliseconds.
    """

    artifact_id: str
    success: bool
    error: str | None = None
    verified: bool = False
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "artifact_id": self.artifact_id,
            "success": self.success,
            "error": self.error,
            "verified": self.verified,
            "duration_ms": round(self.duration_ms, 2),
        }

    def __str__(self) -> str:
        status = "OK" if self.success else "FAIL"
        verified_str = " (verified)" if self.verified else ""
        return (
            f"CleanupAttempt({self.artifact_id[:8]}: {status}"
            f"{verified_str}, {self.duration_ms:.0f}ms)"
        )


@dataclass
class CleanupResult:
    """Aggregated result of cleaning artifacts from a single host.

    Attributes
    ----------
    host:
        Target host IP or hostname.
    total_artifacts:
        Total number of artifacts that were targeted for cleanup.
    cleaned:
        Number of artifacts successfully cleaned.
    failed:
        Number of artifacts where cleanup failed.
    skipped:
        Number of artifacts that were skipped (no cleanup command).
    failures:
        Detailed list of failures with artifact IDs and error messages.
    attempts:
        Detailed list of all cleanup attempts.
    duration_ms:
        Total time taken for the entire cleanup operation in milliseconds.
    started_at:
        UTC timestamp when cleanup started.
    completed_at:
        UTC timestamp when cleanup completed.
    """

    host: str
    total_artifacts: int = 0
    cleaned: int = 0
    failed: int = 0
    skipped: int = 0
    failures: list[dict[str, Any]] = field(default_factory=list)
    attempts: list[CleanupAttempt] = field(default_factory=list)
    duration_ms: float = 0.0
    started_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    completed_at: datetime | None = None

    @property
    def success_rate(self) -> float:
        """Return the cleanup success rate as a percentage (0.0-100.0).

        Returns 100.0 if there were no artifacts to clean.
        """
        actionable = self.total_artifacts - self.skipped
        if actionable <= 0:
            return 100.0
        return (self.cleaned / actionable) * 100.0

    @property
    def all_cleaned(self) -> bool:
        """Return ``True`` if all artifacts were successfully cleaned or skipped."""
        return self.failed == 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "host": self.host,
            "total_artifacts": self.total_artifacts,
            "cleaned": self.cleaned,
            "failed": self.failed,
            "skipped": self.skipped,
            "failures": list(self.failures),
            "attempts": [a.to_dict() for a in self.attempts],
            "duration_ms": round(self.duration_ms, 2),
            "success_rate": round(self.success_rate, 1),
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat()
            if self.completed_at
            else None,
        }

    def __str__(self) -> str:
        return (
            f"CleanupResult({self.host}: "
            f"{self.cleaned}/{self.total_artifacts} cleaned, "
            f"{self.failed} failed, {self.skipped} skipped, "
            f"{self.duration_ms:.0f}ms)"
        )


# ---------------------------------------------------------------------------
# CleanupEngine
# ---------------------------------------------------------------------------


class CleanupEngine:
    """Asynchronous engine for cleaning up artifacts on target systems.

    The engine reads pending artifacts from the :class:`ArtifactRegistry`,
    sorts them by cleanup priority, executes cleanup commands through
    active sessions, verifies removal, and updates the registry.

    Parameters
    ----------
    registry:
        The :class:`ArtifactRegistry` containing tracked artifacts.
    max_retries:
        Maximum number of retry attempts per artifact.  Defaults to 3.
    verify:
        Whether to verify cleanup after each artifact.  Defaults to ``True``.

    Examples
    --------
    ::

        engine = CleanupEngine(registry, max_retries=2)
        result = await engine.cleanup_host("10.0.0.5", session)
        if result.all_cleaned:
            print("All artifacts removed successfully")
    """

    def __init__(
        self,
        registry: ArtifactRegistry,
        max_retries: int = _MAX_RETRY_ATTEMPTS,
        verify: bool = True,
    ) -> None:
        self._registry = registry
        self._max_retries = max_retries
        self._verify = verify
        logger.debug(
            "CleanupEngine initialised (max_retries=%d, verify=%s)",
            max_retries,
            verify,
        )

    # -- Properties ---------------------------------------------------------

    @property
    def registry(self) -> ArtifactRegistry:
        """Return the associated artifact registry."""
        return self._registry

    # -- Host-level cleanup -------------------------------------------------

    async def cleanup_host(self, host: str, session: Any) -> CleanupResult:
        """Clean up all pending artifacts on a specific host.

        Retrieves all pending artifacts for the host, sorts them by
        cleanup priority (persistent mechanisms first, files last),
        and processes each one sequentially.

        Parameters
        ----------
        host:
            Target host IP or hostname.
        session:
            An active session to the target host.  Must support
            ``await session.execute(command)`` returning an object
            with ``.stdout``, ``.stderr``, and ``.return_code``.

        Returns
        -------
        CleanupResult
            Aggregated result with counts and failure details.
        """
        start_time = time.monotonic()
        result = CleanupResult(
            host=host,
            started_at=datetime.now(UTC),
        )

        logger.info("Starting artifact cleanup on host %s", host)

        # Get all pending artifacts for this host.
        pending = self._registry.get_pending_for_host(host)
        result.total_artifacts = len(pending)

        if not pending:
            logger.info("No pending artifacts on host %s", host)
            result.duration_ms = (time.monotonic() - start_time) * 1000
            result.completed_at = datetime.now(UTC)
            return result

        logger.info(
            "Found %d pending artifacts on %s, sorting by priority",
            len(pending),
            host,
        )

        # Sort artifacts by cleanup priority.
        sorted_artifacts = self._sort_by_priority(pending)

        # Process each artifact.
        for tracked in sorted_artifacts:
            attempt = await self._cleanup_single_artifact(tracked, session)
            result.attempts.append(attempt)

            if attempt.success:
                result.cleaned += 1
            elif attempt.error and "no cleanup command" in attempt.error.lower():
                result.skipped += 1
            else:
                result.failed += 1
                result.failures.append({
                    "artifact_id": tracked.artifact_id,
                    "path": tracked.artifact.path,
                    "type": str(tracked.artifact.artifact_type),
                    "error": attempt.error or "Unknown error",
                })

        elapsed = (time.monotonic() - start_time) * 1000
        result.duration_ms = elapsed
        result.completed_at = datetime.now(UTC)

        logger.info(
            "Cleanup on %s complete: %d cleaned, %d failed, %d skipped "
            "(%.0fms)",
            host,
            result.cleaned,
            result.failed,
            result.skipped,
            elapsed,
        )

        return result

    async def cleanup_all(
        self, sessions_map: dict[str, Any]
    ) -> dict[str, CleanupResult]:
        """Clean up all pending artifacts across all hosts.

        Processes each host sequentially using the provided session map.

        Parameters
        ----------
        sessions_map:
            Dictionary mapping host IP/hostname to an active session
            object.  Only hosts with active sessions will be processed.

        Returns
        -------
        dict[str, CleanupResult]
            Dictionary mapping each processed host to its cleanup result.
        """
        results: dict[str, CleanupResult] = {}

        # Get all hosts with pending artifacts.
        hosts_info = self._registry.get_hosts_with_artifacts()

        if not hosts_info:
            logger.info("No hosts with pending artifacts")
            return results

        logger.info(
            "Starting cleanup across %d hosts with pending artifacts",
            len(hosts_info),
        )

        for host_entry in hosts_info:
            host = host_entry["host"]

            if host not in sessions_map:
                logger.warning(
                    "No active session for host %s, skipping cleanup "
                    "(%d pending artifacts)",
                    host,
                    host_entry["pending"],
                )
                # Create a result indicating the host was skipped.
                results[host] = CleanupResult(
                    host=host,
                    total_artifacts=host_entry["pending"],
                    skipped=host_entry["pending"],
                    started_at=datetime.now(UTC),
                    completed_at=datetime.now(UTC),
                )
                continue

            try:
                result = await self.cleanup_host(host, sessions_map[host])
                results[host] = result
            except Exception as exc:
                logger.error(
                    "Cleanup failed for host %s: %s", host, exc
                )
                results[host] = CleanupResult(
                    host=host,
                    total_artifacts=host_entry["pending"],
                    failed=host_entry["pending"],
                    failures=[{
                        "artifact_id": "N/A",
                        "path": "N/A",
                        "type": "N/A",
                        "error": f"Host-level cleanup error: {exc}",
                    }],
                    started_at=datetime.now(UTC),
                    completed_at=datetime.now(UTC),
                )

        # Log summary.
        total_cleaned = sum(r.cleaned for r in results.values())
        total_failed = sum(r.failed for r in results.values())
        total_skipped = sum(r.skipped for r in results.values())
        logger.info(
            "Cleanup complete across %d hosts: %d cleaned, %d failed, "
            "%d skipped",
            len(results),
            total_cleaned,
            total_failed,
            total_skipped,
        )

        return results

    async def cleanup_artifact(
        self, artifact_id: str, session: Any
    ) -> bool:
        """Clean up a single artifact by its ID.

        Parameters
        ----------
        artifact_id:
            UUID of the artifact to clean up.
        session:
            An active session to the host where the artifact resides.

        Returns
        -------
        bool
            ``True`` if the artifact was successfully cleaned, ``False``
            otherwise.
        """
        tracked = self._registry.get_artifact(artifact_id)
        if tracked is None:
            logger.warning(
                "Cannot cleanup artifact %s: not found in registry",
                artifact_id,
            )
            return False

        if not tracked.is_pending:
            logger.info(
                "Artifact %s is not pending (status=%s), skipping",
                artifact_id[:8],
                tracked.status,
            )
            return tracked.is_cleaned

        attempt = await self._cleanup_single_artifact(tracked, session)
        return attempt.success

    # -- Verification -------------------------------------------------------

    async def verify_cleanup(
        self, artifact: TrackedArtifact, session: Any
    ) -> bool:
        """Verify that an artifact has been successfully removed.

        Uses type-specific verification commands to check whether the
        artifact still exists on the target system.

        Parameters
        ----------
        artifact:
            The tracked artifact to verify.
        session:
            An active session to the target host.

        Returns
        -------
        bool
            ``True`` if the artifact has been verified as removed,
            ``False`` if it still exists or verification failed.
        """
        artifact_type = str(artifact.artifact.artifact_type)
        path = artifact.artifact.path

        try:
            verification_cmd = self._get_verification_command(
                artifact_type, path
            )
            if verification_cmd is None:
                logger.debug(
                    "No verification method for artifact type %s",
                    artifact_type,
                )
                return True  # Cannot verify; assume success.

            result = await session.execute(verification_cmd)

            # Interpret the verification result based on artifact type.
            return self._interpret_verification(artifact_type, result)

        except TimeoutError:
            logger.warning(
                "Verification timed out for artifact %s",
                artifact.artifact_id[:8],
            )
            return False
        except Exception as exc:
            logger.warning(
                "Verification failed for artifact %s: %s",
                artifact.artifact_id[:8],
                exc,
            )
            return False

    # -- Internal helpers ---------------------------------------------------

    async def _cleanup_single_artifact(
        self, tracked: TrackedArtifact, session: Any
    ) -> CleanupAttempt:
        """Execute cleanup for a single tracked artifact with retries.

        Parameters
        ----------
        tracked:
            The tracked artifact to clean up.
        session:
            An active session to the target host.

        Returns
        -------
        CleanupAttempt
            Result of the cleanup attempt.
        """
        start_time = time.monotonic()

        # Check if a cleanup command is available.
        if not tracked.has_cleanup_command:
            logger.info(
                "Artifact %s has no cleanup command, marking as SKIPPED",
                tracked.artifact_id[:8],
            )
            self._registry.update_status(
                tracked.artifact_id,
                CleanupStatus.SKIPPED,
                details="No cleanup command defined",
            )
            elapsed = (time.monotonic() - start_time) * 1000
            return CleanupAttempt(
                artifact_id=tracked.artifact_id,
                success=False,
                error="No cleanup command defined",
                verified=False,
                duration_ms=elapsed,
            )

        cleanup_cmd = tracked.artifact.cleanup_command
        last_error: str | None = None

        for attempt_num in range(1, self._max_retries + 1):
            try:
                logger.debug(
                    "Cleanup attempt %d/%d for artifact %s: %s",
                    attempt_num,
                    self._max_retries,
                    tracked.artifact_id[:8],
                    cleanup_cmd,
                )

                result = await session.execute(cleanup_cmd)

                # Check if the command executed without error.
                if result.return_code == 0 or (
                    result.return_code is None and not result.stderr
                ):
                    # Verify cleanup if enabled.
                    verified = False
                    if self._verify:
                        verified = await self.verify_cleanup(
                            tracked, session
                        )
                        if not verified:
                            last_error = (
                                "Cleanup command succeeded but verification "
                                "indicates artifact still exists"
                            )
                            logger.warning(
                                "Artifact %s: command succeeded but "
                                "verification failed (attempt %d/%d)",
                                tracked.artifact_id[:8],
                                attempt_num,
                                self._max_retries,
                            )
                            if attempt_num < self._max_retries:
                                await asyncio.sleep(_RETRY_DELAY)
                            continue
                    else:
                        verified = True

                    # Cleanup successful.
                    self._registry.update_status(
                        tracked.artifact_id,
                        CleanupStatus.CLEANED,
                    )
                    elapsed = (time.monotonic() - start_time) * 1000
                    logger.info(
                        "Artifact %s cleaned successfully "
                        "(attempt %d, verified=%s, %.0fms)",
                        tracked.artifact_id[:8],
                        attempt_num,
                        verified,
                        elapsed,
                    )
                    return CleanupAttempt(
                        artifact_id=tracked.artifact_id,
                        success=True,
                        error=None,
                        verified=verified,
                        duration_ms=elapsed,
                    )
                else:
                    # Command returned a non-zero exit code.
                    stderr = (result.stderr or "").strip()
                    last_error = (
                        f"Command returned exit code {result.return_code}"
                    )
                    if stderr:
                        last_error += f": {stderr}"
                    logger.warning(
                        "Artifact %s: cleanup command failed (attempt "
                        "%d/%d): %s",
                        tracked.artifact_id[:8],
                        attempt_num,
                        self._max_retries,
                        last_error,
                    )

            except TimeoutError:
                last_error = (
                    f"Cleanup command timed out after "
                    f"{_CLEANUP_COMMAND_TIMEOUT}s"
                )
                logger.warning(
                    "Artifact %s: cleanup timed out (attempt %d/%d)",
                    tracked.artifact_id[:8],
                    attempt_num,
                    self._max_retries,
                )
            except Exception as exc:
                last_error = f"Cleanup execution error: {exc}"
                logger.warning(
                    "Artifact %s: cleanup error (attempt %d/%d): %s",
                    tracked.artifact_id[:8],
                    attempt_num,
                    self._max_retries,
                    exc,
                )

            # Wait before retrying.
            if attempt_num < self._max_retries:
                await asyncio.sleep(_RETRY_DELAY)

        # All retries exhausted.
        self._registry.update_status(
            tracked.artifact_id,
            CleanupStatus.FAILED,
            details=last_error,
        )
        elapsed = (time.monotonic() - start_time) * 1000
        logger.error(
            "Artifact %s cleanup FAILED after %d attempts: %s",
            tracked.artifact_id[:8],
            self._max_retries,
            last_error,
        )
        return CleanupAttempt(
            artifact_id=tracked.artifact_id,
            success=False,
            error=last_error,
            verified=False,
            duration_ms=elapsed,
        )

    @staticmethod
    def _sort_by_priority(
        artifacts: list[TrackedArtifact],
    ) -> list[TrackedArtifact]:
        """Sort artifacts by cleanup priority.

        Priority order (cleaned first to last):
        WMI_SUBSCRIPTION > SCHEDULED_TASK > SERVICE > FIREWALL_RULE >
        REGISTRY > NAMED_PIPE > USER > FILE

        Persistent mechanisms must be removed before their supporting
        files to avoid orphaned references.

        Parameters
        ----------
        artifacts:
            List of tracked artifacts to sort.

        Returns
        -------
        list[TrackedArtifact]
            Sorted artifacts (highest priority first).
        """
        return sorted(
            artifacts,
            key=lambda a: _CLEANUP_PRIORITY.get(
                str(a.artifact.artifact_type), _DEFAULT_PRIORITY
            ),
        )

    @staticmethod
    def _get_verification_command(
        artifact_type: str, path: str
    ) -> str | None:
        """Generate a type-specific verification command.

        The command checks whether the artifact still exists on the
        target system.  The output is interpreted by
        :meth:`_interpret_verification`.

        Parameters
        ----------
        artifact_type:
            String representation of the artifact type.
        path:
            Path, name, or identifier of the artifact.

        Returns
        -------
        str or None
            Verification command string, or ``None`` if no verification
            method is available for this artifact type.
        """
        # Escape double quotes in the path for safe shell embedding.
        safe_path = path.replace('"', '""')

        if artifact_type == str(ArtifactType.FILE):
            # Check if the file still exists.
            return f'if exist "{safe_path}" (echo EXISTS) else (echo REMOVED)'

        if artifact_type == str(ArtifactType.SERVICE):
            # Query the service -- if it fails, the service is gone.
            return f'sc query "{safe_path}" 2>&1'

        if artifact_type == str(ArtifactType.REGISTRY):
            # Query the registry key -- if it fails, the key is gone.
            return f'reg query "{safe_path}" 2>&1'

        if artifact_type == str(ArtifactType.SCHEDULED_TASK):
            # Query the scheduled task.
            return f'schtasks /query /tn "{safe_path}" 2>&1'

        if artifact_type == str(ArtifactType.USER):
            # Query the user account.
            return f'net user "{safe_path}" 2>&1'

        if artifact_type == str(ArtifactType.FIREWALL_RULE):
            # Query the firewall rule.
            return (
                f'netsh advfirewall firewall show rule '
                f'name="{safe_path}" 2>&1'
            )

        if artifact_type == str(ArtifactType.WMI_SUBSCRIPTION):
            # Check for WMI event subscription.
            return (
                f'wmic /namespace:"\\\\root\\subscription" path '
                f'__EventFilter where Name="{safe_path}" get Name '
                f'/value 2>&1'
            )

        if artifact_type == str(ArtifactType.NAMED_PIPE):
            # Check if the named pipe handle is active.
            # Named pipes are transient; checking via handle list.
            pipe_name = safe_path.replace("\\\\.\\pipe\\", "")
            return (
                f'powershell -c "'
                f"[System.IO.Directory]::GetFiles("
                f"'\\\\\\\\.\\\\.\\\\pipe\\\\') | "
                f"Where-Object {{ $_ -match '{pipe_name}' }}"
                f'"'
            )

        return None

    @staticmethod
    def _interpret_verification(
        artifact_type: str, result: Any
    ) -> bool:
        """Interpret the output of a verification command.

        Parameters
        ----------
        artifact_type:
            String representation of the artifact type.
        result:
            Execution result object with ``.stdout``, ``.stderr``,
            and ``.return_code`` attributes.

        Returns
        -------
        bool
            ``True`` if the artifact has been removed (no longer exists),
            ``False`` if it still exists.
        """
        stdout = (result.stdout or "").strip().upper()
        stderr = (result.stderr or "").strip().upper()
        return_code = result.return_code

        if artifact_type == str(ArtifactType.FILE):
            # Our command echoes "EXISTS" or "REMOVED".
            if "REMOVED" in stdout:
                return True
            if "EXISTS" in stdout:
                return False
            # If the command itself failed, assume file is gone.
            return return_code != 0

        if artifact_type == str(ArtifactType.SERVICE):
            # sc query fails with specific error if service doesn't exist.
            if return_code != 0:
                return True  # Service not found = successfully removed.
            if "FAILED" in stdout or "1060" in stdout:
                return True  # Error 1060 = service does not exist.
            if "RUNNING" in stdout or "STOPPED" in stdout:
                return False  # Service still exists.
            return True

        if artifact_type == str(ArtifactType.REGISTRY):
            # reg query fails if key doesn't exist.
            if return_code != 0:
                return True  # Key not found = removed.
            if "ERROR" in stdout or "ERROR" in stderr:
                return True
            return False  # Key still exists (query succeeded).

        if artifact_type == str(ArtifactType.SCHEDULED_TASK):
            # schtasks /query fails if task doesn't exist.
            if return_code != 0:
                return True  # Task not found = removed.
            if "ERROR" in stdout or "ERROR" in stderr:
                return True
            return False  # Task still exists.

        if artifact_type == str(ArtifactType.USER):
            # net user fails if user doesn't exist.
            if return_code != 0:
                return True  # User not found.
            if "NOT FOUND" in stdout or "COULD NOT" in stdout:
                return True
            return False  # User still exists.

        if artifact_type == str(ArtifactType.FIREWALL_RULE):
            # netsh shows "No rules match" if rule doesn't exist.
            return bool("NO RULES" in stdout or return_code != 0)

        if artifact_type == str(ArtifactType.WMI_SUBSCRIPTION):
            # wmic returns empty or error if subscription doesn't exist.
            return bool(return_code != 0 or not stdout or "NO INSTANCE" in stdout)

        if artifact_type == str(ArtifactType.NAMED_PIPE):
            # If no output, pipe is not active.
            return bool(not stdout)

        # Unknown type -- assume cleaned if command didn't error.
        return return_code != 0

    # -- Utility methods ----------------------------------------------------

    def get_cleanup_order_preview(
        self, host: str
    ) -> list[dict[str, Any]]:
        """Preview the cleanup order for a host without executing anything.

        Useful for operators to review what will be cleaned and in what
        order before committing to the cleanup.

        Parameters
        ----------
        host:
            Target host IP or hostname.

        Returns
        -------
        list[dict[str, Any]]
            Ordered list of artifact summaries showing cleanup sequence.
        """
        pending = self._registry.get_pending_for_host(host)
        sorted_artifacts = self._sort_by_priority(pending)

        preview: list[dict[str, Any]] = []
        for idx, tracked in enumerate(sorted_artifacts, start=1):
            type_str = str(tracked.artifact.artifact_type)
            preview.append({
                "order": idx,
                "artifact_id": tracked.artifact_id,
                "type": type_str,
                "path": tracked.artifact.path,
                "priority": _CLEANUP_PRIORITY.get(
                    type_str, _DEFAULT_PRIORITY
                ),
                "has_cleanup_command": tracked.has_cleanup_command,
                "cleanup_command": tracked.artifact.cleanup_command,
                "module": tracked.module_name,
            })

        return preview

    @staticmethod
    def get_priority_label(artifact_type: str) -> str:
        """Return a human-readable priority label for an artifact type.

        Parameters
        ----------
        artifact_type:
            String representation of the artifact type.

        Returns
        -------
        str
            Priority label such as ``"CRITICAL"`` or ``"LOW"``.
        """
        priority = _CLEANUP_PRIORITY.get(artifact_type, _DEFAULT_PRIORITY)

        if priority <= 1:
            return "CRITICAL"
        if priority <= 3:
            return "HIGH"
        if priority <= 5:
            return "MEDIUM"
        if priority <= 7:
            return "LOW"
        return "UNKNOWN"

    async def dry_run(
        self, host: str
    ) -> list[dict[str, Any]]:
        """Perform a dry-run cleanup showing what would be executed.

        Does not execute any commands on the target system.

        Parameters
        ----------
        host:
            Target host IP or hostname.

        Returns
        -------
        list[dict[str, Any]]
            List of planned cleanup actions with details.
        """
        pending = self._registry.get_pending_for_host(host)
        sorted_artifacts = self._sort_by_priority(pending)

        plan: list[dict[str, Any]] = []
        for idx, tracked in enumerate(sorted_artifacts, start=1):
            type_str = str(tracked.artifact.artifact_type)
            action: str
            if not tracked.has_cleanup_command:
                action = "SKIP (no cleanup command)"
            else:
                action = f"EXECUTE: {tracked.artifact.cleanup_command}"

            verification_cmd = self._get_verification_command(
                type_str, tracked.artifact.path
            )

            plan.append({
                "step": idx,
                "artifact_id": tracked.artifact_id,
                "type": type_str,
                "path": tracked.artifact.path,
                "priority": self.get_priority_label(type_str),
                "action": action,
                "verification": verification_cmd or "N/A",
                "module": tracked.module_name,
                "description": tracked.artifact.description,
            })

        return plan
