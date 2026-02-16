"""Unit tests for winxploit.core.workspace components.

Tests cover:
- WorkspaceMeta creation, to_dict, from_dict, save, load
- WorkspaceManager create, switch, delete, rename, update, list, exists, get
- Name validation (forbidden chars, empty, too long)
- Default workspace auto-creation
- Error handling for missing/duplicate workspaces
"""

from __future__ import annotations

from pathlib import Path

import pytest

from winxploit.core.exceptions import WorkspaceError
from winxploit.core.workspace import WorkspaceManager, WorkspaceMeta


# =============================================================================
# WorkspaceMeta Tests
# =============================================================================


class TestWorkspaceMeta:
    """Tests for WorkspaceMeta creation, serialisation, save, and load."""

    def test_creation_with_defaults(self):
        meta = WorkspaceMeta(name="test")
        assert meta.name == "test"
        assert meta.description == ""
        assert meta.target_range == ""
        assert meta.db_path == ""
        assert meta.tags == []
        assert meta.notes == ""
        assert meta.created_at  # non-empty ISO string

    def test_creation_with_all_fields(self):
        meta = WorkspaceMeta(
            name="engagement1",
            description="Corp pentest",
            target_range="10.0.0.0/24",
            db_path="/tmp/eng1.db",
            tags=["internal", "2026"],
            notes="Important engagement",
        )
        assert meta.name == "engagement1"
        assert meta.description == "Corp pentest"
        assert meta.target_range == "10.0.0.0/24"
        assert meta.tags == ["internal", "2026"]

    def test_to_dict_roundtrip(self):
        meta = WorkspaceMeta(
            name="test",
            description="desc",
            target_range="192.168.1.0/24",
            db_path="/tmp/test.db",
            tags=["a", "b"],
            notes="some notes",
        )
        d = meta.to_dict()
        restored = WorkspaceMeta.from_dict(d)
        assert restored.name == meta.name
        assert restored.description == meta.description
        assert restored.target_range == meta.target_range
        assert restored.db_path == meta.db_path
        assert restored.tags == meta.tags
        assert restored.notes == meta.notes
        assert restored.created_at == meta.created_at

    def test_from_dict_with_missing_fields(self):
        d = {"name": "minimal"}
        meta = WorkspaceMeta.from_dict(d)
        assert meta.name == "minimal"
        assert meta.description == ""
        assert meta.target_range == ""
        assert meta.db_path == ""
        assert meta.tags == []
        assert meta.notes == ""

    def test_save_creates_workspace_json(self, tmp_path: Path):
        meta = WorkspaceMeta(name="test", description="test workspace")
        ws_dir = tmp_path / "test"
        meta.save(ws_dir)

        json_file = ws_dir / "workspace.json"
        assert json_file.exists()
        assert json_file.stat().st_size > 0

    def test_load_reads_back(self, tmp_path: Path):
        meta = WorkspaceMeta(
            name="roundtrip",
            description="load test",
            tags=["tag1"],
        )
        ws_dir = tmp_path / "roundtrip"
        meta.save(ws_dir)

        loaded = WorkspaceMeta.load(ws_dir)
        assert loaded.name == "roundtrip"
        assert loaded.description == "load test"
        assert loaded.tags == ["tag1"]

    def test_load_missing_file_raises(self, tmp_path: Path):
        ws_dir = tmp_path / "nonexistent"
        ws_dir.mkdir()
        with pytest.raises(WorkspaceError, match="metadata not found"):
            WorkspaceMeta.load(ws_dir)


# =============================================================================
# WorkspaceManager Tests
# =============================================================================


class TestWorkspaceManager:
    """Tests for the full WorkspaceManager lifecycle."""

    @pytest.fixture
    def mgr(self, tmp_path: Path) -> WorkspaceManager:
        return WorkspaceManager(base_dir=tmp_path / "workspaces")

    def test_create_workspace(self, mgr: WorkspaceManager):
        meta = mgr.create("project1", description="Test project")
        assert meta.name == "project1"
        assert meta.description == "Test project"
        assert mgr.exists("project1")

    def test_create_duplicate_raises(self, mgr: WorkspaceManager):
        mgr.create("dup")
        with pytest.raises(WorkspaceError, match="already exists"):
            mgr.create("dup")

    def test_switch_to_workspace(self, mgr: WorkspaceManager):
        mgr.create("target")
        result = mgr.switch("target")
        assert result.name == "target"
        assert mgr.current_name == "target"

    def test_switch_nonexistent_raises(self, mgr: WorkspaceManager):
        with pytest.raises(WorkspaceError, match="does not exist"):
            mgr.switch("ghost")

    def test_delete_workspace(self, mgr: WorkspaceManager):
        mgr.create("deleteme")
        mgr.delete("deleteme")
        assert not mgr.exists("deleteme")

    def test_delete_active_without_force_raises(self, mgr: WorkspaceManager):
        mgr.create("active")
        mgr.switch("active")
        with pytest.raises(WorkspaceError, match="Cannot delete active"):
            mgr.delete("active")

    def test_delete_default_without_force_raises(self, mgr: WorkspaceManager):
        mgr.create("default", description="Default workspace")
        with pytest.raises(WorkspaceError, match="Cannot delete the 'default'"):
            mgr.delete("default")

    def test_force_delete_active(self, mgr: WorkspaceManager):
        mgr.create("active2")
        mgr.switch("active2")
        mgr.delete("active2", force=True)
        assert not mgr.exists("active2")

    def test_force_delete_default(self, mgr: WorkspaceManager):
        mgr.create("default", description="Default workspace")
        mgr.delete("default", force=True)
        assert not mgr.exists("default")

    def test_rename_workspace(self, mgr: WorkspaceManager):
        mgr.create("old_name")
        meta = mgr.rename("old_name", "new_name")
        assert meta.name == "new_name"
        assert mgr.exists("new_name")
        assert not mgr.exists("old_name")

    def test_rename_to_existing_raises(self, mgr: WorkspaceManager):
        mgr.create("alpha")
        mgr.create("beta")
        with pytest.raises(WorkspaceError, match="already exists"):
            mgr.rename("alpha", "beta")

    def test_rename_nonexistent_raises(self, mgr: WorkspaceManager):
        with pytest.raises(WorkspaceError, match="does not exist"):
            mgr.rename("missing", "newname")

    def test_update_metadata_fields(self, mgr: WorkspaceManager):
        mgr.create("updatable")
        updated = mgr.update(
            "updatable",
            description="updated desc",
            target_range="10.0.0.0/8",
            tags=["new"],
            notes="new notes",
        )
        assert updated.description == "updated desc"
        assert updated.target_range == "10.0.0.0/8"
        assert updated.tags == ["new"]
        assert updated.notes == "new notes"

    def test_list_workspaces_sorted(self, mgr: WorkspaceManager):
        mgr.create("charlie")
        mgr.create("alpha")
        mgr.create("bravo")
        result = mgr.list_workspaces()
        names = [m.name for m in result]
        assert names == ["alpha", "bravo", "charlie"]

    def test_exists_true(self, mgr: WorkspaceManager):
        mgr.create("existing")
        assert mgr.exists("existing") is True

    def test_exists_false(self, mgr: WorkspaceManager):
        assert mgr.exists("nope") is False

    def test_get_workspace(self, mgr: WorkspaceManager):
        mgr.create("gettable", description="get me")
        meta = mgr.get("gettable")
        assert meta.name == "gettable"
        assert meta.description == "get me"

    def test_get_nonexistent_raises(self, mgr: WorkspaceManager):
        with pytest.raises(WorkspaceError, match="does not exist"):
            mgr.get("nonexistent")

    def test_delete_nonexistent_raises(self, mgr: WorkspaceManager):
        with pytest.raises(WorkspaceError, match="does not exist"):
            mgr.delete("no_such_workspace")


# =============================================================================
# Name Validation Tests
# =============================================================================


class TestNameValidation:
    """Tests for workspace name validation."""

    @pytest.fixture
    def mgr(self, tmp_path: Path) -> WorkspaceManager:
        return WorkspaceManager(base_dir=tmp_path / "workspaces")

    def test_empty_name_raises(self, mgr: WorkspaceManager):
        with pytest.raises(WorkspaceError, match="must not be empty"):
            mgr.create("")

    @pytest.mark.parametrize("char", list("/\\:*?\"<>|. "))
    def test_forbidden_char_raises(self, mgr: WorkspaceManager, char: str):
        with pytest.raises(WorkspaceError, match="forbidden characters"):
            mgr.create(f"bad{char}name")

    def test_name_over_128_chars_raises(self, mgr: WorkspaceManager):
        long_name = "a" * 129
        with pytest.raises(WorkspaceError, match="must not exceed 128"):
            mgr.create(long_name)

    def test_valid_names_pass(self, mgr: WorkspaceManager):
        valid_names = ["project1", "my-workspace", "test_2026", "ABC"]
        for name in valid_names:
            meta = mgr.create(name)
            assert meta.name == name


# =============================================================================
# Default Workspace Tests
# =============================================================================


class TestDefaultWorkspace:
    """Tests for automatic default workspace creation."""

    @pytest.fixture
    def mgr(self, tmp_path: Path) -> WorkspaceManager:
        return WorkspaceManager(base_dir=tmp_path / "workspaces")

    def test_current_auto_creates_default(self, mgr: WorkspaceManager):
        # Accessing current when nothing exists should auto-create "default"
        current = mgr.current
        assert current.name == "default"
        assert mgr.exists("default")

    def test_current_name_returns_default(self, mgr: WorkspaceManager):
        assert mgr.current_name == "default"

    def test_current_db_path_returns_path(self, mgr: WorkspaceManager):
        db_path = mgr.current_db_path
        assert "default" in db_path
        assert db_path.endswith(".db")

    def test_repr(self, mgr: WorkspaceManager):
        r = repr(mgr)
        assert "WorkspaceManager" in r
