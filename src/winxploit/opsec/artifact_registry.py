"""
winxploit.opsec.artifact_registry - Artifact Tracking Registry
==============================================================

Provides an in-memory registry that tracks every forensic artifact
created by Winxploit modules on target systems.  Each artifact is
wrapped in a :class:`TrackedArtifact` envelope that records host,
session, module origin, cleanup status, and timing metadata.

The registry supports filtering, statistics, JSON export/import, and
acts as the central data store consumed by the :class:`CleanupEngine`
and :class:`ArtifactReporter`.

Usage::

    from winxploit.core.module_result import Artifact, ArtifactType, ArtifactAction
    from winxploit.opsec.artifact_registry import ArtifactRegistry

    registry = ArtifactRegistry(workspace="engagement_01")
    artifact = Artifact(
        artifact_type=ArtifactType.FILE,
        path="C:\\\\Windows\\\\Temp\\\\payload.exe",
        action=ArtifactAction.UPLOADED,
        cleanup_command='del /f "C:\\\\Windows\\\\Temp\\\\payload.exe"',
        description="Uploaded payload binary",
    )
    tracked = registry.register(artifact, host="10.0.0.5", module_name="smb_upload")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.core.module_result import (
    Artifact,
    ArtifactType,
    CleanupStatus,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class TrackedArtifact:
    """Wraps a base :class:`Artifact` with tracking metadata.

    Attributes
    ----------
    artifact_id:
        Unique identifier (UUID4 string) for this tracked artifact.
    artifact:
        The underlying :class:`Artifact` dataclass from module execution.
    host:
        IP address or hostname of the target where the artifact resides.
    session_id:
        Identifier of the session used when the artifact was created.
    module_name:
        Name of the Winxploit module that created the artifact.
    registered_at:
        UTC timestamp when the artifact was registered in the tracker.
    cleaned_at:
        UTC timestamp when cleanup was successfully completed, or ``None``.
    cleanup_attempts:
        Number of cleanup attempts made for this artifact.
    last_error:
        Error message from the most recent failed cleanup attempt, or ``None``.
    """

    artifact_id: str
    artifact: Artifact
    host: str
    session_id: str | None = None
    module_name: str | None = None
    registered_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    cleaned_at: datetime | None = None
    cleanup_attempts: int = 0
    last_error: str | None = None

    # -- Convenience properties ---------------------------------------------

    @property
    def status(self) -> CleanupStatus:
        """Return the current cleanup status from the underlying artifact."""
        return CleanupStatus(self.artifact.cleanup_status)

    @property
    def artifact_type(self) -> ArtifactType | str:
        """Return the artifact type from the underlying artifact."""
        return self.artifact.artifact_type

    @property
    def path(self) -> str:
        """Return the artifact path from the underlying artifact."""
        return self.artifact.path

    @property
    def has_cleanup_command(self) -> bool:
        """Return ``True`` if a cleanup command is defined."""
        return self.artifact.cleanup_command is not None and bool(
            self.artifact.cleanup_command.strip()
        )

    @property
    def is_pending(self) -> bool:
        """Return ``True`` if the artifact has not been cleaned yet."""
        return self.status == CleanupStatus.PENDING

    @property
    def is_cleaned(self) -> bool:
        """Return ``True`` if the artifact has been successfully cleaned."""
        return self.status == CleanupStatus.CLEANED

    @property
    def is_failed(self) -> bool:
        """Return ``True`` if cleanup of this artifact has failed."""
        return self.status == CleanupStatus.FAILED

    # -- Serialisation helpers -----------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation.

        Returns
        -------
        dict[str, Any]
            Serialised tracked artifact including nested artifact data.
        """
        return {
            "artifact_id": self.artifact_id,
            "artifact": self.artifact.to_dict(),
            "host": self.host,
            "session_id": self.session_id,
            "module_name": self.module_name,
            "registered_at": self.registered_at.isoformat(),
            "cleaned_at": self.cleaned_at.isoformat()
            if self.cleaned_at
            else None,
            "cleanup_attempts": self.cleanup_attempts,
            "last_error": self.last_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrackedArtifact:
        """Reconstruct a :class:`TrackedArtifact` from a dictionary.

        Parameters
        ----------
        data:
            Dictionary previously produced by :meth:`to_dict`.

        Returns
        -------
        TrackedArtifact
            Reconstructed instance.
        """
        cleaned_at_raw = data.get("cleaned_at")
        cleaned_at = (
            datetime.fromisoformat(cleaned_at_raw)
            if cleaned_at_raw
            else None
        )
        registered_at_raw = data.get("registered_at")
        registered_at = (
            datetime.fromisoformat(registered_at_raw)
            if registered_at_raw
            else datetime.now(UTC)
        )

        return cls(
            artifact_id=data["artifact_id"],
            artifact=Artifact.from_dict(data["artifact"]),
            host=data["host"],
            session_id=data.get("session_id"),
            module_name=data.get("module_name"),
            registered_at=registered_at,
            cleaned_at=cleaned_at,
            cleanup_attempts=data.get("cleanup_attempts", 0),
            last_error=data.get("last_error"),
        )

    def __str__(self) -> str:
        return (
            f"[{self.artifact_id[:8]}] {self.artifact.artifact_type}:"
            f"{self.artifact.path} on {self.host} "
            f"({self.status})"
        )

    def __repr__(self) -> str:
        return (
            f"TrackedArtifact(artifact_id={self.artifact_id!r}, "
            f"host={self.host!r}, "
            f"type={self.artifact.artifact_type!r}, "
            f"path={self.artifact.path!r}, "
            f"status={self.status!r})"
        )


@dataclass
class ArtifactStats:
    """Aggregated statistics for the artifact registry.

    Attributes
    ----------
    total:
        Total number of tracked artifacts.
    by_type:
        Count of artifacts grouped by :class:`ArtifactType`.
    by_status:
        Count of artifacts grouped by :class:`CleanupStatus`.
    by_host:
        Count of artifacts grouped by target host.
    pending_count:
        Number of artifacts with ``PENDING`` cleanup status.
    cleaned_count:
        Number of artifacts with ``CLEANED`` status.
    failed_count:
        Number of artifacts with ``FAILED`` status.
    """

    total: int = 0
    by_type: dict[str, int] = field(default_factory=dict)
    by_status: dict[str, int] = field(default_factory=dict)
    by_host: dict[str, int] = field(default_factory=dict)
    pending_count: int = 0
    cleaned_count: int = 0
    failed_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation.

        Returns
        -------
        dict[str, Any]
            Serialised statistics.
        """
        return {
            "total": self.total,
            "by_type": dict(self.by_type),
            "by_status": dict(self.by_status),
            "by_host": dict(self.by_host),
            "pending_count": self.pending_count,
            "cleaned_count": self.cleaned_count,
            "failed_count": self.failed_count,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactStats:
        """Reconstruct :class:`ArtifactStats` from a dictionary.

        Parameters
        ----------
        data:
            Dictionary previously produced by :meth:`to_dict`.

        Returns
        -------
        ArtifactStats
            Reconstructed instance.
        """
        return cls(
            total=data.get("total", 0),
            by_type=data.get("by_type", {}),
            by_status=data.get("by_status", {}),
            by_host=data.get("by_host", {}),
            pending_count=data.get("pending_count", 0),
            cleaned_count=data.get("cleaned_count", 0),
            failed_count=data.get("failed_count", 0),
        )

    def __str__(self) -> str:
        return (
            f"ArtifactStats(total={self.total}, pending={self.pending_count}, "
            f"cleaned={self.cleaned_count}, failed={self.failed_count}, "
            f"hosts={len(self.by_host)})"
        )


# ---------------------------------------------------------------------------
# ArtifactRegistry
# ---------------------------------------------------------------------------


class ArtifactRegistry:
    """In-memory registry for tracking all artifacts created during an engagement.

    The registry stores :class:`TrackedArtifact` objects indexed by their
    unique ``artifact_id``.  It supports optional workspace labelling,
    thread-safe operations, filtering, statistics, and JSON persistence.

    Parameters
    ----------
    workspace:
        Optional workspace or engagement name for labelling exported data.
        When ``None``, defaults to ``"default"``.

    Examples
    --------
    ::

        registry = ArtifactRegistry(workspace="internal_pentest_2026")
        tracked = registry.register(artifact, host="10.0.0.5")
        print(registry.get_stats())
    """

    def __init__(self, workspace: str | None = None) -> None:
        self._workspace: str = workspace or "default"
        self._artifacts: dict[str, TrackedArtifact] = {}
        self._lock = threading.Lock()
        logger.debug(
            "ArtifactRegistry initialised for workspace %r", self._workspace
        )

    # -- Properties ---------------------------------------------------------

    @property
    def workspace(self) -> str:
        """Return the workspace name."""
        return self._workspace

    @property
    def count(self) -> int:
        """Return the total number of tracked artifacts."""
        with self._lock:
            return len(self._artifacts)

    @property
    def is_empty(self) -> bool:
        """Return ``True`` if the registry contains no artifacts."""
        with self._lock:
            return len(self._artifacts) == 0

    # -- Core operations ----------------------------------------------------

    def register(
        self,
        artifact: Artifact,
        host: str,
        session_id: str | None = None,
        module_name: str | None = None,
    ) -> TrackedArtifact:
        """Register a new artifact in the tracking registry.

        Wraps the provided :class:`Artifact` in a :class:`TrackedArtifact`
        with a unique ID and tracking metadata, then stores it.

        Parameters
        ----------
        artifact:
            The base artifact produced by a module.
        host:
            IP address or hostname of the target system.
        session_id:
            Optional session identifier used when creating the artifact.
        module_name:
            Optional name of the module that created the artifact.

        Returns
        -------
        TrackedArtifact
            The newly registered tracked artifact with assigned ID.

        Raises
        ------
        ValueError
            If ``host`` is empty or ``None``.
        """
        if not host or not host.strip():
            raise ValueError("host must be a non-empty string")

        artifact_id = str(uuid.uuid4())

        tracked = TrackedArtifact(
            artifact_id=artifact_id,
            artifact=artifact,
            host=host.strip(),
            session_id=session_id,
            module_name=module_name,
            registered_at=datetime.now(UTC),
        )

        with self._lock:
            self._artifacts[artifact_id] = tracked

        logger.info(
            "Registered artifact %s: %s:%s on %s (module=%s)",
            artifact_id[:8],
            artifact.artifact_type,
            artifact.path,
            host,
            module_name or "unknown",
        )

        return tracked

    def get_artifact(self, artifact_id: str) -> TrackedArtifact | None:
        """Retrieve a tracked artifact by its unique ID.

        Parameters
        ----------
        artifact_id:
            The UUID string assigned during registration.

        Returns
        -------
        TrackedArtifact or None
            The tracked artifact, or ``None`` if no artifact with the
            given ID exists.
        """
        with self._lock:
            return self._artifacts.get(artifact_id)

    def list_artifacts(
        self,
        host: str | None = None,
        session_id: str | None = None,
        module_name: str | None = None,
        artifact_type: ArtifactType | str | None = None,
        status: CleanupStatus | str | None = None,
    ) -> list[TrackedArtifact]:
        """List artifacts with optional filtering.

        All filter parameters are optional.  When multiple filters are
        provided, they are combined with logical AND.

        Parameters
        ----------
        host:
            Filter by target host (case-insensitive match).
        session_id:
            Filter by session ID.
        module_name:
            Filter by module name (case-insensitive match).
        artifact_type:
            Filter by artifact type.
        status:
            Filter by cleanup status.

        Returns
        -------
        list[TrackedArtifact]
            Matching artifacts sorted by registration time (oldest first).
        """
        # Normalise filter values.
        host_lower = host.strip().lower() if host else None
        module_lower = module_name.strip().lower() if module_name else None
        type_str = str(artifact_type) if artifact_type else None
        status_str = str(status) if status else None

        results: list[TrackedArtifact] = []

        with self._lock:
            for tracked in self._artifacts.values():
                # Apply host filter.
                if host_lower and tracked.host.lower() != host_lower:
                    continue

                # Apply session filter.
                if session_id and tracked.session_id != session_id:
                    continue

                # Apply module filter.
                if module_lower:
                    tracked_module = (tracked.module_name or "").lower()
                    if tracked_module != module_lower:
                        continue

                # Apply type filter.
                if type_str and str(tracked.artifact.artifact_type) != type_str:
                    continue

                # Apply status filter.
                if status_str and str(tracked.artifact.cleanup_status) != status_str:
                    continue

                results.append(tracked)

        # Sort by registration time, oldest first.
        results.sort(key=lambda t: t.registered_at)
        return results

    def update_status(
        self,
        artifact_id: str,
        status: CleanupStatus | str,
        details: str | None = None,
    ) -> bool:
        """Update the cleanup status of a tracked artifact.

        Parameters
        ----------
        artifact_id:
            The UUID of the artifact to update.
        status:
            New cleanup status value.
        details:
            Optional details string.  For ``FAILED`` status, this is
            stored in :attr:`TrackedArtifact.last_error`.  For ``CLEANED``
            status, the ``cleaned_at`` timestamp is set.

        Returns
        -------
        bool
            ``True`` if the artifact was found and updated, ``False``
            otherwise.
        """
        status_enum = CleanupStatus(status) if isinstance(status, str) else status

        with self._lock:
            tracked = self._artifacts.get(artifact_id)
            if tracked is None:
                logger.warning(
                    "Cannot update status: artifact %s not found", artifact_id
                )
                return False

            tracked.artifact.cleanup_status = status_enum

            if status_enum == CleanupStatus.CLEANED:
                tracked.cleaned_at = datetime.now(UTC)
                tracked.last_error = None
                logger.info(
                    "Artifact %s marked as CLEANED", artifact_id[:8]
                )
            elif status_enum == CleanupStatus.FAILED:
                tracked.cleanup_attempts += 1
                tracked.last_error = details
                logger.warning(
                    "Artifact %s cleanup FAILED (attempt %d): %s",
                    artifact_id[:8],
                    tracked.cleanup_attempts,
                    details or "no details",
                )
            elif status_enum == CleanupStatus.SKIPPED:
                logger.info(
                    "Artifact %s marked as SKIPPED: %s",
                    artifact_id[:8],
                    details or "no reason",
                )
            else:
                logger.debug(
                    "Artifact %s status set to %s",
                    artifact_id[:8],
                    status_enum,
                )

        return True

    def get_stats(self) -> ArtifactStats:
        """Compute aggregated statistics across all tracked artifacts.

        Returns
        -------
        ArtifactStats
            Statistics including totals, per-type counts, per-status
            counts, and per-host counts.
        """
        by_type: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_host: dict[str, int] = {}
        pending_count = 0
        cleaned_count = 0
        failed_count = 0

        with self._lock:
            total = len(self._artifacts)

            for tracked in self._artifacts.values():
                # Count by type.
                type_key = str(tracked.artifact.artifact_type)
                by_type[type_key] = by_type.get(type_key, 0) + 1

                # Count by status.
                status_key = str(tracked.artifact.cleanup_status)
                by_status[status_key] = by_status.get(status_key, 0) + 1

                # Count by host.
                by_host[tracked.host] = by_host.get(tracked.host, 0) + 1

                # Count specific statuses.
                current_status = CleanupStatus(tracked.artifact.cleanup_status)
                if current_status == CleanupStatus.PENDING:
                    pending_count += 1
                elif current_status == CleanupStatus.CLEANED:
                    cleaned_count += 1
                elif current_status == CleanupStatus.FAILED:
                    failed_count += 1

        return ArtifactStats(
            total=total,
            by_type=by_type,
            by_status=by_status,
            by_host=by_host,
            pending_count=pending_count,
            cleaned_count=cleaned_count,
            failed_count=failed_count,
        )

    def get_hosts_with_artifacts(self) -> list[dict[str, Any]]:
        """Return a list of hosts that have pending artifacts.

        Returns
        -------
        list[dict[str, Any]]
            Each entry contains ``"host"`` (IP/hostname), ``"pending"``
            (count of pending artifacts), and ``"total"`` (total count
            for that host).  Only hosts with at least one pending
            artifact are included.  Sorted by pending count descending.
        """
        host_pending: dict[str, int] = {}
        host_total: dict[str, int] = {}

        with self._lock:
            for tracked in self._artifacts.values():
                host = tracked.host
                host_total[host] = host_total.get(host, 0) + 1
                if CleanupStatus(tracked.artifact.cleanup_status) == CleanupStatus.PENDING:
                    host_pending[host] = host_pending.get(host, 0) + 1

        results: list[dict[str, Any]] = []
        for host, pending in host_pending.items():
            if pending > 0:
                results.append({
                    "host": host,
                    "pending": pending,
                    "total": host_total.get(host, pending),
                })

        # Sort by pending count descending, then host ascending.
        results.sort(key=lambda r: (-r["pending"], r["host"]))
        return results

    def clear_cleaned(self) -> int:
        """Remove all artifacts with ``CLEANED`` status from the registry.

        This frees memory by purging artifacts that have been successfully
        cleaned up and no longer need tracking.

        Returns
        -------
        int
            Number of artifacts removed.
        """
        removed = 0
        with self._lock:
            to_remove: list[str] = []
            for artifact_id, tracked in self._artifacts.items():
                if CleanupStatus(tracked.artifact.cleanup_status) == CleanupStatus.CLEANED:
                    to_remove.append(artifact_id)

            for artifact_id in to_remove:
                del self._artifacts[artifact_id]
                removed += 1

        if removed:
            logger.info("Cleared %d cleaned artifacts from registry", removed)

        return removed

    def remove_artifact(self, artifact_id: str) -> bool:
        """Remove a specific artifact from the registry.

        Parameters
        ----------
        artifact_id:
            The UUID of the artifact to remove.

        Returns
        -------
        bool
            ``True`` if the artifact was found and removed, ``False``
            otherwise.
        """
        with self._lock:
            if artifact_id in self._artifacts:
                del self._artifacts[artifact_id]
                logger.debug("Removed artifact %s from registry", artifact_id[:8])
                return True
            return False

    # -- Bulk registration --------------------------------------------------

    def register_many(
        self,
        artifacts: list[Artifact],
        host: str,
        session_id: str | None = None,
        module_name: str | None = None,
    ) -> list[TrackedArtifact]:
        """Register multiple artifacts at once.

        Convenience method that calls :meth:`register` for each artifact
        in the list.

        Parameters
        ----------
        artifacts:
            List of base artifacts to register.
        host:
            Target host for all artifacts.
        session_id:
            Optional session identifier.
        module_name:
            Optional module name.

        Returns
        -------
        list[TrackedArtifact]
            List of newly registered tracked artifacts.
        """
        tracked_list: list[TrackedArtifact] = []
        for artifact in artifacts:
            try:
                tracked = self.register(
                    artifact=artifact,
                    host=host,
                    session_id=session_id,
                    module_name=module_name,
                )
                tracked_list.append(tracked)
            except Exception as exc:
                logger.error(
                    "Failed to register artifact %s: %s",
                    artifact.path,
                    exc,
                )
        return tracked_list

    # -- Serialisation / persistence ----------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Serialise the entire registry to a dictionary.

        Returns
        -------
        dict[str, Any]
            Dictionary containing workspace name, export timestamp,
            and all tracked artifacts.
        """
        with self._lock:
            artifacts_list = [
                tracked.to_dict()
                for tracked in sorted(
                    self._artifacts.values(),
                    key=lambda t: t.registered_at,
                )
            ]

        return {
            "workspace": self._workspace,
            "exported_at": datetime.now(UTC).isoformat(),
            "artifact_count": len(artifacts_list),
            "artifacts": artifacts_list,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactRegistry:
        """Reconstruct an :class:`ArtifactRegistry` from a dictionary.

        Parameters
        ----------
        data:
            Dictionary previously produced by :meth:`to_dict`.

        Returns
        -------
        ArtifactRegistry
            Reconstructed registry with all artifacts restored.
        """
        workspace = data.get("workspace", "default")
        registry = cls(workspace=workspace)

        for artifact_data in data.get("artifacts", []):
            try:
                tracked = TrackedArtifact.from_dict(artifact_data)
                with registry._lock:
                    registry._artifacts[tracked.artifact_id] = tracked
            except Exception as exc:
                logger.error(
                    "Failed to restore artifact from dict: %s", exc
                )

        logger.info(
            "Restored %d artifacts for workspace %r",
            registry.count,
            workspace,
        )
        return registry

    def export_json(self, path: str | Path) -> None:
        """Export the registry to a JSON file.

        Parameters
        ----------
        path:
            Filesystem path where the JSON file will be written.

        Raises
        ------
        OSError
            If the file cannot be written.
        """
        export_path = Path(path)
        export_data = self.to_dict()

        export_path.parent.mkdir(parents=True, exist_ok=True)

        with open(export_path, "w", encoding="utf-8") as fh:
            json.dump(export_data, fh, indent=2, default=str)

        logger.info(
            "Exported %d artifacts to %s",
            export_data["artifact_count"],
            export_path,
        )

    @classmethod
    def import_json(cls, path: str | Path) -> ArtifactRegistry:
        """Import a registry from a JSON file.

        Parameters
        ----------
        path:
            Filesystem path to the JSON file.

        Returns
        -------
        ArtifactRegistry
            Reconstructed registry.

        Raises
        ------
        FileNotFoundError
            If the file does not exist.
        json.JSONDecodeError
            If the file contains invalid JSON.
        """
        import_path = Path(path)

        with open(import_path, encoding="utf-8") as fh:
            data = json.load(fh)

        registry = cls.from_dict(data)
        logger.info(
            "Imported %d artifacts from %s", registry.count, import_path
        )
        return registry

    # -- Search / query helpers ---------------------------------------------

    def find_by_path(self, path: str, host: str | None = None) -> list[TrackedArtifact]:
        """Find artifacts matching a specific path.

        Parameters
        ----------
        path:
            The artifact path to search for (case-insensitive).
        host:
            Optional host filter to narrow the search.

        Returns
        -------
        list[TrackedArtifact]
            Matching artifacts.
        """
        path_lower = path.lower()
        host_lower = host.strip().lower() if host else None
        results: list[TrackedArtifact] = []

        with self._lock:
            for tracked in self._artifacts.values():
                if tracked.artifact.path.lower() != path_lower:
                    continue
                if host_lower and tracked.host.lower() != host_lower:
                    continue
                results.append(tracked)

        return results

    def find_by_module(self, module_name: str) -> list[TrackedArtifact]:
        """Find all artifacts created by a specific module.

        Parameters
        ----------
        module_name:
            Module name to search for (case-insensitive).

        Returns
        -------
        list[TrackedArtifact]
            Matching artifacts sorted by registration time.
        """
        module_lower = module_name.lower()
        results: list[TrackedArtifact] = []

        with self._lock:
            for tracked in self._artifacts.values():
                if (tracked.module_name or "").lower() == module_lower:
                    results.append(tracked)

        results.sort(key=lambda t: t.registered_at)
        return results

    def get_pending_for_host(self, host: str) -> list[TrackedArtifact]:
        """Get all pending artifacts for a specific host.

        Convenience method commonly used by the cleanup engine.

        Parameters
        ----------
        host:
            Target host IP or hostname.

        Returns
        -------
        list[TrackedArtifact]
            Pending artifacts for the host, sorted by registration time.
        """
        return self.list_artifacts(
            host=host,
            status=CleanupStatus.PENDING,
        )

    def get_all_hosts(self) -> list[str]:
        """Return a sorted list of all unique hosts in the registry.

        Returns
        -------
        list[str]
            Unique host identifiers.
        """
        with self._lock:
            hosts = {tracked.host for tracked in self._artifacts.values()}
        return sorted(hosts)

    # -- Dunder methods -----------------------------------------------------

    def __len__(self) -> int:
        """Return the number of tracked artifacts."""
        with self._lock:
            return len(self._artifacts)

    def __contains__(self, artifact_id: str) -> bool:
        """Check if an artifact ID exists in the registry."""
        with self._lock:
            return artifact_id in self._artifacts

    def __iter__(self):
        """Iterate over all tracked artifacts (sorted by registration time)."""
        with self._lock:
            items = sorted(
                self._artifacts.values(),
                key=lambda t: t.registered_at,
            )
        return iter(items)

    def __str__(self) -> str:
        stats = self.get_stats()
        return (
            f"ArtifactRegistry(workspace={self._workspace!r}, "
            f"total={stats.total}, pending={stats.pending_count}, "
            f"cleaned={stats.cleaned_count}, failed={stats.failed_count})"
        )

    def __repr__(self) -> str:
        return (
            f"ArtifactRegistry(workspace={self._workspace!r}, "
            f"count={self.count})"
        )
