"""
winxploit.core.workspace - Workspace Management
=================================================

A *workspace* is an isolated environment with its own database, target
scope, and operational history.  The default workspace is called
``"default"`` and is created automatically on first use.

Workspace metadata and SQLite databases live under
``~/.winxploit/workspaces/<name>/``.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.core.exceptions import WorkspaceError

logger = logging.getLogger("winxploit.core.workspace")

_WINXPLOIT_HOME: Path = Path(
    os.environ.get("WINXPLOIT_HOME", "~/.winxploit")
).expanduser()
_WORKSPACES_DIR: Path = _WINXPLOIT_HOME / "workspaces"


# ---------------------------------------------------------------------------
# WorkspaceMeta
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class WorkspaceMeta:
    """Persisted metadata for a single workspace.

    Attributes:
        name:          Unique workspace name (filesystem-safe).
        description:   Free-form description of the engagement.
        created_at:    UTC timestamp of creation.
        target_range:  CIDR notation or comma-separated target list.
        db_path:       Absolute path to the workspace SQLite database.
        tags:          Arbitrary string tags for organisation.
        notes:         Long-form operator notes.
    """

    name: str
    description: str = ""
    created_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    target_range: str = ""
    db_path: str = ""
    tags: list[str] = field(default_factory=list)
    notes: str = ""

    # -- Serialisation -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-safe dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WorkspaceMeta:
        """Reconstruct from a dictionary."""
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            created_at=data.get(
                "created_at", datetime.now(UTC).isoformat()
            ),
            target_range=data.get("target_range", ""),
            db_path=data.get("db_path", ""),
            tags=data.get("tags", []),
            notes=data.get("notes", ""),
        )

    def save(self, directory: Path) -> None:
        """Persist metadata as ``workspace.json`` in *directory*."""
        directory.mkdir(parents=True, exist_ok=True)
        meta_file = directory / "workspace.json"
        meta_file.write_text(
            json.dumps(self.to_dict(), indent=2, default=str),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, directory: Path) -> WorkspaceMeta:
        """Load from ``workspace.json`` in *directory*.

        Raises:
            WorkspaceError: If the metadata file is missing or unreadable.
        """
        meta_file = directory / "workspace.json"
        if not meta_file.exists():
            raise WorkspaceError(
                f"Workspace metadata not found at {meta_file}",
            )
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise WorkspaceError(
                f"Failed to read workspace metadata: {meta_file}",
                details=str(exc),
            ) from exc
        return cls.from_dict(data)


# ---------------------------------------------------------------------------
# WorkspaceManager
# ---------------------------------------------------------------------------


class WorkspaceManager:
    """Manages the full lifecycle of workspaces.

    Args:
        base_dir: Override the default ``~/.winxploit/workspaces`` directory.
    """

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self._base_dir: Path = Path(base_dir) if base_dir else _WORKSPACES_DIR
        self._current: WorkspaceMeta | None = None
        self._base_dir.mkdir(parents=True, exist_ok=True)

    # -- Properties ----------------------------------------------------------

    @property
    def current(self) -> WorkspaceMeta:
        """Return the active workspace, initialising ``"default"`` if needed.

        Raises:
            WorkspaceError: If no workspace has been activated and the default
                cannot be created.
        """
        if self._current is None:
            if not self.exists("default"):
                self.create("default", description="Default workspace")
            self.switch("default")
        assert self._current is not None
        return self._current

    @property
    def current_name(self) -> str:
        """Shortcut for ``current.name``."""
        return self.current.name

    @property
    def current_db_path(self) -> str:
        """Absolute path to the current workspace's SQLite database."""
        return self.current.db_path

    # -- CRUD ----------------------------------------------------------------

    def create(
        self,
        name: str,
        *,
        description: str = "",
        target_range: str = "",
        tags: list[str] | None = None,
    ) -> WorkspaceMeta:
        """Create a new workspace.

        Args:
            name:         Filesystem-safe name (no slashes, no dots).
            description:  Free-form description.
            target_range: CIDR or comma-separated target scope.
            tags:         Optional tags for organisation.

        Returns:
            The newly created :class:`WorkspaceMeta`.

        Raises:
            WorkspaceError: If the name is invalid or already taken.
        """
        self._validate_name(name)

        ws_dir = self._base_dir / name
        if ws_dir.exists():
            raise WorkspaceError(f"Workspace '{name}' already exists")

        db_path = str(ws_dir / f"{name}.db")
        meta = WorkspaceMeta(
            name=name,
            description=description,
            target_range=target_range,
            db_path=db_path,
            tags=tags or [],
        )

        ws_dir.mkdir(parents=True, exist_ok=True)
        meta.save(ws_dir)
        logger.info("Created workspace '%s' at %s", name, ws_dir)
        return meta

    def switch(self, name: str) -> WorkspaceMeta:
        """Switch the active workspace.

        Args:
            name: Name of an existing workspace.

        Returns:
            The now-active :class:`WorkspaceMeta`.

        Raises:
            WorkspaceError: If the workspace does not exist.
        """
        ws_dir = self._base_dir / name
        if not ws_dir.exists():
            raise WorkspaceError(f"Workspace '{name}' does not exist")

        self._current = WorkspaceMeta.load(ws_dir)
        logger.info("Switched to workspace '%s'", name)
        return self._current

    def delete(self, name: str, *, force: bool = False) -> None:
        """Delete a workspace and its database.

        Args:
            name:  Workspace name.
            force: If ``True``, delete even if it is the active workspace.

        Raises:
            WorkspaceError: If *name* is the active workspace and *force* is
                ``False``, or if the workspace does not exist.
        """
        if not force and self._current is not None and self._current.name == name:
            raise WorkspaceError(
                f"Cannot delete active workspace '{name}' without force=True"
            )

        if name == "default" and not force:
            raise WorkspaceError(
                "Cannot delete the 'default' workspace without force=True"
            )

        ws_dir = self._base_dir / name
        if not ws_dir.exists():
            raise WorkspaceError(f"Workspace '{name}' does not exist")

        shutil.rmtree(ws_dir)
        logger.info("Deleted workspace '%s'", name)

        if self._current is not None and self._current.name == name:
            self._current = None

    def rename(self, old_name: str, new_name: str) -> WorkspaceMeta:
        """Rename an existing workspace.

        Args:
            old_name: Current workspace name.
            new_name: Desired new name.

        Returns:
            Updated :class:`WorkspaceMeta`.

        Raises:
            WorkspaceError: On naming conflicts or missing workspace.
        """
        self._validate_name(new_name)

        old_dir = self._base_dir / old_name
        new_dir = self._base_dir / new_name
        if not old_dir.exists():
            raise WorkspaceError(f"Workspace '{old_name}' does not exist")
        if new_dir.exists():
            raise WorkspaceError(f"Workspace '{new_name}' already exists")

        meta = WorkspaceMeta.load(old_dir)
        meta.name = new_name
        new_db = str(new_dir / f"{new_name}.db")
        meta.db_path = new_db

        old_dir.rename(new_dir)

        # Rename the DB file inside the directory if it exists.
        old_db_file = new_dir / f"{old_name}.db"
        new_db_file = new_dir / f"{new_name}.db"
        if old_db_file.exists():
            old_db_file.rename(new_db_file)

        meta.save(new_dir)

        if self._current is not None and self._current.name == old_name:
            self._current = meta

        logger.info("Renamed workspace '%s' -> '%s'", old_name, new_name)
        return meta

    def update(
        self,
        name: str,
        *,
        description: str | None = None,
        target_range: str | None = None,
        tags: list[str] | None = None,
        notes: str | None = None,
    ) -> WorkspaceMeta:
        """Update metadata fields of an existing workspace.

        Only supplied keyword arguments are changed; ``None`` means *no change*.

        Returns:
            Updated :class:`WorkspaceMeta`.
        """
        ws_dir = self._base_dir / name
        if not ws_dir.exists():
            raise WorkspaceError(f"Workspace '{name}' does not exist")

        meta = WorkspaceMeta.load(ws_dir)
        if description is not None:
            meta.description = description
        if target_range is not None:
            meta.target_range = target_range
        if tags is not None:
            meta.tags = tags
        if notes is not None:
            meta.notes = notes
        meta.save(ws_dir)

        if self._current is not None and self._current.name == name:
            self._current = meta

        return meta

    # -- Queries -------------------------------------------------------------

    def list_workspaces(self) -> list[WorkspaceMeta]:
        """Return metadata for every workspace on disk.

        Returns:
            A list of :class:`WorkspaceMeta` sorted by name.
        """
        results: list[WorkspaceMeta] = []
        if not self._base_dir.exists():
            return results
        for child in sorted(self._base_dir.iterdir()):
            meta_file = child / "workspace.json"
            if child.is_dir() and meta_file.exists():
                try:
                    results.append(WorkspaceMeta.load(child))
                except WorkspaceError:
                    logger.warning("Skipping corrupt workspace at %s", child)
        return results

    def exists(self, name: str) -> bool:
        """Check whether a workspace with *name* exists on disk."""
        return (self._base_dir / name / "workspace.json").exists()

    def get(self, name: str) -> WorkspaceMeta:
        """Load and return metadata for a named workspace.

        Raises:
            WorkspaceError: If the workspace does not exist.
        """
        ws_dir = self._base_dir / name
        if not ws_dir.exists():
            raise WorkspaceError(f"Workspace '{name}' does not exist")
        return WorkspaceMeta.load(ws_dir)

    # -- Internal ------------------------------------------------------------

    @staticmethod
    def _validate_name(name: str) -> None:
        """Ensure a workspace name is filesystem-safe.

        Raises:
            WorkspaceError: If the name contains forbidden characters or is
                empty.
        """
        if not name:
            raise WorkspaceError("Workspace name must not be empty")
        forbidden = set("/\\:*?\"<>|. ")
        bad = forbidden & set(name)
        if bad:
            raise WorkspaceError(
                f"Workspace name contains forbidden characters: {''.join(sorted(bad))}"
            )
        if len(name) > 128:
            raise WorkspaceError("Workspace name must not exceed 128 characters")

    def __repr__(self) -> str:
        active = self._current.name if self._current else "None"
        return f"<WorkspaceManager base_dir={self._base_dir!s} active={active!r}>"
