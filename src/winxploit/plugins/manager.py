"""
winxploit.plugins.manager - Plugin Lifecycle Manager
=====================================================

Manages the full lifecycle of community plugins: install, remove, update,
list, search, enable, and disable.  Plugins are stored under
``~/.winxploit/plugins/`` and tracked via a JSON registry.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from winxploit.plugins.api import (
    PluginInfo,
    PluginManifest,
    PluginStatus,
)
from winxploit.plugins.validator import PluginValidator, ValidationResult

logger = logging.getLogger("winxploit.plugins.manager")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_PLUGIN_DIR = Path.home() / ".winxploit" / "plugins"
REGISTRY_FILENAME = "plugin_registry.json"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class InstallResult:
    """Result of a plugin install operation.

    Attributes:
        success:            Whether the installation succeeded.
        plugin_name:        Name of the installed plugin.
        plugin_version:     Version of the installed plugin.
        install_path:       Filesystem path where the plugin was installed.
        validation_result:  Validation findings from pre-install check.
        message:            Human-readable status message.
        error:              Error details if installation failed.
    """

    success: bool
    plugin_name: str = ""
    plugin_version: str = ""
    install_path: str = ""
    validation_result: ValidationResult | None = None
    message: str = ""
    error: str = ""


@dataclass(slots=True)
class SearchResult:
    """A single result from a plugin search.

    Attributes:
        name:         Plugin name.
        version:      Version string.
        author:       Author name.
        description:  Short description.
        installed:    Whether the plugin is currently installed.
        categories:   Plugin categories.
    """

    name: str
    version: str = ""
    author: str = ""
    description: str = ""
    installed: bool = False
    categories: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# PluginManager
# ---------------------------------------------------------------------------


class PluginManager:
    """Manage community plugin lifecycle.

    Handles installation, removal, updating, listing, and searching of
    plugins.  Plugins are stored in a configurable directory (default:
    ``~/.winxploit/plugins/``) and tracked via a JSON registry file.

    Args:
        plugin_dir:  Directory where plugins are installed.
        validator:   Optional :class:`PluginValidator` instance.

    Usage::

        manager = PluginManager()
        result = await manager.install("/path/to/my-plugin")
        if result.success:
            print(f"Installed: {result.plugin_name}")
    """

    def __init__(
        self,
        plugin_dir: Path | str | None = None,
        validator: PluginValidator | None = None,
    ) -> None:
        self._plugin_dir = Path(plugin_dir) if plugin_dir else DEFAULT_PLUGIN_DIR
        self._validator = validator or PluginValidator()
        self._registry: dict[str, PluginInfo] = {}
        self._ensure_directories()
        self._load_registry()

    # ------------------------------------------------------------------
    # Directory management
    # ------------------------------------------------------------------

    @property
    def plugin_dir(self) -> Path:
        """Return the plugin storage directory."""
        return self._plugin_dir

    def _ensure_directories(self) -> None:
        """Create the plugin directory structure if it does not exist."""
        self._plugin_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Registry persistence
    # ------------------------------------------------------------------

    def _registry_path(self) -> Path:
        return self._plugin_dir / REGISTRY_FILENAME

    def _load_registry(self) -> None:
        """Load the plugin registry from disk."""
        path = self._registry_path()
        if not path.is_file():
            self._registry = {}
            return

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self._registry = {
                name: PluginInfo.from_dict(info)
                for name, info in data.items()
            }
            logger.info("Loaded %d plugin(s) from registry", len(self._registry))
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            logger.error("Failed to load plugin registry: %s", exc)
            self._registry = {}

    def _save_registry(self) -> None:
        """Persist the plugin registry to disk."""
        data = {
            name: info.to_dict() for name, info in self._registry.items()
        }
        path = self._registry_path()
        path.write_text(
            json.dumps(data, indent=2, default=str),
            encoding="utf-8",
        )
        logger.debug("Plugin registry saved (%d entries)", len(data))

    # ------------------------------------------------------------------
    # Install
    # ------------------------------------------------------------------

    async def install(self, source: str, *, skip_validation: bool = False) -> InstallResult:
        """Install a plugin from a local path or git repository URL.

        Args:
            source:           Filesystem path or git URL.
            skip_validation:  If ``True``, skip the safety validation.

        Returns:
            An :class:`InstallResult` describing the outcome.
        """
        logger.info("Installing plugin from: %s", source)

        # Determine source type
        if source.startswith(("http://", "https://", "git@", "git://")):
            return await self._install_from_git(source, skip_validation=skip_validation)
        else:
            return await self._install_from_path(source, skip_validation=skip_validation)

    async def _install_from_path(
        self, source_path: str, *, skip_validation: bool = False
    ) -> InstallResult:
        """Install a plugin from a local directory."""
        src = Path(source_path).resolve()

        if not src.is_dir():
            return InstallResult(
                success=False,
                error=f"Source path is not a directory: {src}",
            )

        # Load manifest
        manifest = self._load_manifest(src)
        if manifest is None:
            return InstallResult(
                success=False,
                error=f"No valid manifest.json found in {src}",
            )

        # Check if already installed
        if manifest.name in self._registry:
            existing = self._registry[manifest.name]
            return InstallResult(
                success=False,
                plugin_name=manifest.name,
                error=(
                    f"Plugin '{manifest.name}' is already installed "
                    f"(version {existing.version}). Use 'update' instead."
                ),
            )

        # Validate
        validation_result: ValidationResult | None = None
        if not skip_validation:
            validation_result = self._validator.validate(str(src))
            if not validation_result.is_valid:
                return InstallResult(
                    success=False,
                    plugin_name=manifest.name,
                    validation_result=validation_result,
                    error="Plugin failed safety validation",
                )

        # Copy to plugin directory
        dest = self._plugin_dir / manifest.name
        try:
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(src, dest, dirs_exist_ok=True)
        except OSError as exc:
            return InstallResult(
                success=False,
                plugin_name=manifest.name,
                error=f"Failed to copy plugin files: {exc}",
            )

        # Install Python dependencies
        dep_errors = self._install_dependencies(manifest)
        if dep_errors:
            logger.warning(
                "Dependency installation warnings for %s: %s",
                manifest.name,
                "; ".join(dep_errors),
            )

        # Register
        info = PluginInfo(
            manifest=manifest,
            install_path=str(dest),
            status=PluginStatus.INSTALLED,
            installed_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        self._registry[manifest.name] = info
        self._save_registry()

        logger.info("Plugin installed: %s v%s", manifest.name, manifest.version)
        return InstallResult(
            success=True,
            plugin_name=manifest.name,
            plugin_version=manifest.version,
            install_path=str(dest),
            validation_result=validation_result,
            message=f"Successfully installed {manifest.name} v{manifest.version}",
        )

    async def _install_from_git(
        self, url: str, *, skip_validation: bool = False
    ) -> InstallResult:
        """Clone a git repository and install as a plugin."""
        import tempfile

        with tempfile.TemporaryDirectory(prefix="wxplugin_") as tmpdir:
            clone_dir = Path(tmpdir) / "repo"

            try:
                proc = subprocess.run(
                    ["git", "clone", "--depth", "1", url, str(clone_dir)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                if proc.returncode != 0:
                    return InstallResult(
                        success=False,
                        error=f"Git clone failed: {proc.stderr.strip()}",
                    )
            except FileNotFoundError:
                return InstallResult(
                    success=False,
                    error="Git is not installed or not on PATH",
                )
            except subprocess.TimeoutExpired:
                return InstallResult(
                    success=False,
                    error="Git clone timed out (120s limit)",
                )

            return await self._install_from_path(
                str(clone_dir), skip_validation=skip_validation
            )

    # ------------------------------------------------------------------
    # Remove
    # ------------------------------------------------------------------

    async def remove(self, name: str) -> bool:
        """Remove an installed plugin.

        Args:
            name: The plugin name.

        Returns:
            ``True`` if the plugin was found and removed.
        """
        if name not in self._registry:
            logger.warning("Plugin not found: %s", name)
            return False

        info = self._registry[name]
        install_path = Path(info.install_path)

        # Remove files
        if install_path.is_dir():
            try:
                shutil.rmtree(install_path)
            except OSError as exc:
                logger.error("Failed to remove plugin files: %s", exc)
                return False

        # Remove from registry
        del self._registry[name]
        self._save_registry()

        logger.info("Plugin removed: %s", name)
        return True

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    async def update(self, name: str, source: str | None = None) -> InstallResult:
        """Update an installed plugin.

        If *source* is not provided, the original repository URL from
        the manifest is used (if available).

        Args:
            name:   The plugin name.
            source: Optional new source path or URL.

        Returns:
            An :class:`InstallResult`.
        """
        if name not in self._registry:
            return InstallResult(
                success=False,
                plugin_name=name,
                error=f"Plugin '{name}' is not installed",
            )

        info = self._registry[name]

        # Determine update source
        update_source = source
        if update_source is None:
            update_source = info.manifest.repository
        if not update_source:
            return InstallResult(
                success=False,
                plugin_name=name,
                error=(
                    "No update source specified and no repository URL in manifest"
                ),
            )

        # Save old version info
        old_version = info.version

        # Remove the existing installation
        await self.remove(name)

        # Install the new version
        result = await self.install(update_source)

        if result.success:
            result.message = (
                f"Updated {name} from v{old_version} to v{result.plugin_version}"
            )
            # Update the timestamp
            if name in self._registry:
                self._registry[name].updated_at = datetime.now(UTC)
                self._save_registry()

        return result

    # ------------------------------------------------------------------
    # List / Search
    # ------------------------------------------------------------------

    def list_plugins(
        self, status: PluginStatus | None = None
    ) -> list[PluginInfo]:
        """List all installed plugins.

        Args:
            status: If given, filter by status.

        Returns:
            A list of :class:`PluginInfo` objects.
        """
        plugins = list(self._registry.values())
        if status is not None:
            plugins = [p for p in plugins if p.status == status]
        return sorted(plugins, key=lambda p: p.name)

    def get_plugin(self, name: str) -> PluginInfo | None:
        """Get information about an installed plugin.

        Args:
            name: The plugin name.

        Returns:
            A :class:`PluginInfo` or ``None`` if not found.
        """
        return self._registry.get(name)

    def search(self, keyword: str) -> list[SearchResult]:
        """Search installed plugins by keyword.

        Matches against name, description, author, categories, and tags.

        Args:
            keyword: Search term (case-insensitive).

        Returns:
            A list of :class:`SearchResult` objects.
        """
        results: list[SearchResult] = []
        kw = keyword.lower()

        for name, info in self._registry.items():
            manifest = info.manifest
            searchable = " ".join(
                [
                    manifest.name,
                    manifest.description,
                    manifest.author,
                    " ".join(manifest.categories),
                    " ".join(manifest.tags),
                ]
            ).lower()

            if kw in searchable:
                results.append(
                    SearchResult(
                        name=manifest.name,
                        version=manifest.version,
                        author=manifest.author,
                        description=manifest.description,
                        installed=True,
                        categories=manifest.categories,
                    )
                )

        return sorted(results, key=lambda r: r.name)

    # ------------------------------------------------------------------
    # Enable / Disable
    # ------------------------------------------------------------------

    def enable_plugin(self, name: str) -> bool:
        """Enable a disabled plugin.

        Returns:
            ``True`` if the plugin was found and enabled.
        """
        if name not in self._registry:
            return False
        self._registry[name].status = PluginStatus.ACTIVE
        self._save_registry()
        logger.info("Plugin enabled: %s", name)
        return True

    def disable_plugin(self, name: str) -> bool:
        """Disable a plugin without removing it.

        Returns:
            ``True`` if the plugin was found and disabled.
        """
        if name not in self._registry:
            return False
        self._registry[name].status = PluginStatus.DISABLED
        self._save_registry()
        logger.info("Plugin disabled: %s", name)
        return True

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_manifest(plugin_path: Path) -> PluginManifest | None:
        """Load a manifest.json from a plugin directory."""
        manifest_file = plugin_path / "manifest.json"
        if not manifest_file.is_file():
            return None

        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
            return PluginManifest.from_dict(data)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            logger.error("Failed to parse manifest: %s", exc)
            return None

    @staticmethod
    def _install_dependencies(manifest: PluginManifest) -> list[str]:
        """Install Python package dependencies declared in the manifest.

        Returns a list of error messages (empty if all succeeded).
        """
        errors: list[str] = []

        for dep in manifest.dependencies:
            if dep.optional:
                continue

            spec = dep.name
            if dep.version_spec:
                spec += dep.version_spec

            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "pip", "install", spec],
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )
                if proc.returncode != 0:
                    errors.append(
                        f"Failed to install '{spec}': {proc.stderr.strip()}"
                    )
                else:
                    logger.info("Installed dependency: %s", spec)
            except subprocess.TimeoutExpired:
                errors.append(f"Timeout installing '{spec}'")
            except Exception as exc:
                errors.append(f"Error installing '{spec}': {exc}")

        return errors

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    @property
    def installed_count(self) -> int:
        """Return the number of installed plugins."""
        return len(self._registry)

    def __repr__(self) -> str:
        return (
            f"<PluginManager dir={self._plugin_dir} "
            f"plugins={self.installed_count}>"
        )

    def format_plugin_table(self) -> str:
        """Return a human-readable table of installed plugins."""
        plugins = self.list_plugins()
        if not plugins:
            return "  (no plugins installed)"

        lines: list[str] = []
        lines.append(
            f"  {'Name':<25} {'Version':<12} {'Status':<12} {'Author':<20} {'Description'}"
        )
        lines.append("  " + "-" * 90)

        for p in plugins:
            desc = p.description[:40] + "..." if len(p.description) > 40 else p.description
            lines.append(
                f"  {p.name:<25} {p.version:<12} {p.status.value:<12} "
                f"{p.author:<20} {desc}"
            )

        return "\n".join(lines)
