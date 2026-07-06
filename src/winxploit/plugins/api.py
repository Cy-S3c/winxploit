"""
winxploit.plugins.api - Plugin API Contract
=============================================

Defines the stable, versioned API (v1) that community plugins interact with.
Provides the :class:`PluginAPI` facade, the :class:`PluginManifest` metadata
schema, and the :class:`PluginInfo` runtime descriptor.

All third-party modules **must** conform to the contracts defined here to be
loaded by the :class:`~winxploit.plugins.manager.PluginManager`.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from winxploit.core.event_bus import Event, EventBus
from winxploit.core.module_base import BaseModule, ModuleOption, OptionType

logger = logging.getLogger("winxploit.plugins.api")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_VERSION = "1.0"
MIN_FRAMEWORK_VERSION = "0.1.0"


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class PluginStatus(StrEnum):
    """Lifecycle status of an installed plugin."""

    INSTALLED = "installed"
    ACTIVE = "active"
    DISABLED = "disabled"
    ERROR = "error"
    UPDATING = "updating"


class PluginCategory(StrEnum):
    """High-level category for a plugin."""

    EXPLOIT = "exploit"
    RECON = "recon"
    CREDENTIAL = "credential"
    ESCALATION = "escalation"
    LATERAL = "lateral"
    PERSISTENCE = "persistence"
    EVASION = "evasion"
    AUXILIARY = "auxiliary"
    REPORTING = "reporting"
    INTEGRATION = "integration"


# ---------------------------------------------------------------------------
# Manifest / Metadata
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class PluginDependency:
    """Describes a dependency required by a plugin.

    Attributes:
        name:         Dependency package name.
        version_spec: PEP 440 version specifier (e.g. ``">=1.2,<2.0"``).
        optional:     Whether the dependency is optional.
    """

    name: str
    version_spec: str = ""
    optional: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version_spec": self.version_spec,
            "optional": self.optional,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginDependency:
        return cls(
            name=data["name"],
            version_spec=data.get("version_spec", ""),
            optional=data.get("optional", False),
        )


@dataclass(slots=True)
class PluginManifest:
    """Metadata manifest for a community plugin.

    This dataclass mirrors the ``manifest.json`` file that must exist
    at the root of every plugin package.

    Attributes:
        name:                 Unique plugin identifier (lowercase, hyphens OK).
        version:              Semantic version string (e.g. ``"1.0.0"``).
        author:               Author name or organisation.
        description:          Short human-readable description.
        module_paths:         List of module dotted-paths provided by this
                              plugin (e.g. ``["recon/custom/scanner"]``).
        dependencies:         Required third-party packages.
        min_winxploit_version: Minimum framework version required.
        api_version:          Plugin API version this manifest targets.
        license:              SPDX licence identifier.
        homepage:             URL to the project page.
        repository:           URL to the source repository.
        categories:           High-level categories.
        tags:                 Free-form search tags.
        entry_point:          Python module path for the plugin's entry point.
        hooks:                List of hook points this plugin registers.
        install_hooks:        Scripts to run on install/remove.
    """

    name: str
    version: str
    author: str
    description: str
    module_paths: list[str] = field(default_factory=list)
    dependencies: list[PluginDependency] = field(default_factory=list)
    min_winxploit_version: str = MIN_FRAMEWORK_VERSION
    api_version: str = API_VERSION
    license: str = ""
    homepage: str = ""
    repository: str = ""
    categories: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    entry_point: str = ""
    hooks: list[str] = field(default_factory=list)
    install_hooks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialise the manifest to a JSON-safe dictionary."""
        return {
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "module_paths": self.module_paths,
            "dependencies": [d.to_dict() for d in self.dependencies],
            "min_winxploit_version": self.min_winxploit_version,
            "api_version": self.api_version,
            "license": self.license,
            "homepage": self.homepage,
            "repository": self.repository,
            "categories": self.categories,
            "tags": self.tags,
            "entry_point": self.entry_point,
            "hooks": self.hooks,
            "install_hooks": self.install_hooks,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginManifest:
        """Reconstruct a :class:`PluginManifest` from a dictionary."""
        deps = [
            PluginDependency.from_dict(d) if isinstance(d, dict) else PluginDependency(name=d)
            for d in data.get("dependencies", [])
        ]
        return cls(
            name=data["name"],
            version=data["version"],
            author=data.get("author", ""),
            description=data.get("description", ""),
            module_paths=data.get("module_paths", []),
            dependencies=deps,
            min_winxploit_version=data.get(
                "min_winxploit_version", MIN_FRAMEWORK_VERSION
            ),
            api_version=data.get("api_version", API_VERSION),
            license=data.get("license", ""),
            homepage=data.get("homepage", ""),
            repository=data.get("repository", ""),
            categories=data.get("categories", []),
            tags=data.get("tags", []),
            entry_point=data.get("entry_point", ""),
            hooks=data.get("hooks", []),
            install_hooks=data.get("install_hooks", {}),
        )

    def validate(self) -> list[str]:
        """Validate the manifest and return a list of error messages."""
        errors: list[str] = []
        if not self.name:
            errors.append("Manifest 'name' is required")
        if not self.version:
            errors.append("Manifest 'version' is required")
        if not self.author:
            errors.append("Manifest 'author' is required")
        if not self.description:
            errors.append("Manifest 'description' is required")
        # Name format: lowercase, alphanumeric, hyphens
        import re
        if self.name and not re.match(r"^[a-z0-9][a-z0-9\-]*$", self.name):
            errors.append(
                "Manifest 'name' must be lowercase alphanumeric with hyphens"
            )
        return errors


@dataclass(slots=True)
class PluginInfo:
    """Runtime metadata for an installed plugin.

    Attributes:
        manifest:         The plugin's manifest.
        install_path:     Filesystem path where the plugin is installed.
        status:           Current lifecycle status.
        installed_at:     UTC timestamp of installation.
        updated_at:       UTC timestamp of last update.
        loaded_modules:   Module paths successfully loaded from this plugin.
        error_message:    Error details if ``status`` is ``ERROR``.
    """

    manifest: PluginManifest
    install_path: str = ""
    status: PluginStatus = PluginStatus.INSTALLED
    installed_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    updated_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    loaded_modules: list[str] = field(default_factory=list)
    error_message: str = ""

    @property
    def name(self) -> str:
        return self.manifest.name

    @property
    def version(self) -> str:
        return self.manifest.version

    @property
    def author(self) -> str:
        return self.manifest.author

    @property
    def description(self) -> str:
        return self.manifest.description

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest": self.manifest.to_dict(),
            "install_path": self.install_path,
            "status": self.status.value,
            "installed_at": self.installed_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "loaded_modules": self.loaded_modules,
            "error_message": self.error_message,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginInfo:
        return cls(
            manifest=PluginManifest.from_dict(data["manifest"]),
            install_path=data.get("install_path", ""),
            status=PluginStatus(data.get("status", "installed")),
            installed_at=datetime.fromisoformat(data["installed_at"])
            if "installed_at" in data
            else datetime.now(UTC),
            updated_at=datetime.fromisoformat(data["updated_at"])
            if "updated_at" in data
            else datetime.now(UTC),
            loaded_modules=data.get("loaded_modules", []),
            error_message=data.get("error_message", ""),
        )


# ---------------------------------------------------------------------------
# PluginAPI -- the stable facade that plugins interact with
# ---------------------------------------------------------------------------


class PluginAPI:
    """Stable versioned API (v1) for community modules.

    This class is the primary interface that plugin code uses to interact
    with the Winxploit framework.  It wraps internal subsystems (event bus,
    module registry, credential store, etc.) behind a well-defined contract
    so that plugin authors are shielded from internal refactors.

    Args:
        event_bus:  The framework's event bus instance.
        framework_version:  The current Winxploit version string.

    Usage (within a plugin)::

        api = PluginAPI(event_bus=bus)
        api.publish_event("plugin.loaded", data={"name": "my-plugin"})
    """

    VERSION = API_VERSION

    def __init__(
        self,
        event_bus: EventBus | None = None,
        framework_version: str = MIN_FRAMEWORK_VERSION,
    ) -> None:
        self._event_bus = event_bus or EventBus()
        self._framework_version = framework_version
        self._registered_modules: dict[str, type[BaseModule]] = {}
        self._plugin_data: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # API version info
    # ------------------------------------------------------------------

    @property
    def api_version(self) -> str:
        """Return the API version."""
        return self.VERSION

    @property
    def framework_version(self) -> str:
        """Return the framework version."""
        return self._framework_version

    # ------------------------------------------------------------------
    # Module registration
    # ------------------------------------------------------------------

    def register_module(
        self, module_path: str, module_class: type[BaseModule]
    ) -> None:
        """Register a module class from a plugin.

        Args:
            module_path:   The canonical module path (e.g.
                           ``"recon/custom/scanner"``).
            module_class:  The module class (must inherit from
                           :class:`BaseModule`).

        Raises:
            TypeError: If *module_class* does not inherit from
                       :class:`BaseModule`.
            ValueError: If *module_path* is already registered.
        """
        if not (isinstance(module_class, type) and issubclass(module_class, BaseModule)):
            raise TypeError(
                f"Module class must inherit from BaseModule, "
                f"got {module_class!r}"
            )
        if module_path in self._registered_modules:
            raise ValueError(
                f"Module path '{module_path}' is already registered"
            )
        self._registered_modules[module_path] = module_class
        logger.info("Plugin registered module: %s", module_path)

    def unregister_module(self, module_path: str) -> bool:
        """Remove a previously registered module.

        Returns:
            ``True`` if the module was found and removed.
        """
        if module_path in self._registered_modules:
            del self._registered_modules[module_path]
            logger.info("Plugin unregistered module: %s", module_path)
            return True
        return False

    def get_registered_modules(self) -> dict[str, type[BaseModule]]:
        """Return a copy of all registered plugin modules."""
        return dict(self._registered_modules)

    # ------------------------------------------------------------------
    # Event integration
    # ------------------------------------------------------------------

    async def publish_event(
        self,
        name: str,
        data: dict[str, Any] | None = None,
        source: str = "plugin",
    ) -> Event:
        """Publish an event on the framework's event bus.

        Args:
            name:   Event name (e.g. ``"plugin.my_event"``).
            data:   Event payload.
            source: Source label.

        Returns:
            The published :class:`Event`.
        """
        return await self._event_bus.publish(name, data=data, source=source)

    def subscribe(
        self, pattern: str, handler: Any
    ) -> str:
        """Subscribe to events on the event bus.

        Args:
            pattern: Event name or wildcard pattern.
            handler: Async callable ``(Event) -> None``.

        Returns:
            Subscription ID.
        """
        return self._event_bus.subscribe(pattern, handler)

    def unsubscribe(self, subscription_id: str) -> bool:
        """Unsubscribe from events.

        Args:
            subscription_id: ID returned by :meth:`subscribe`.

        Returns:
            ``True`` if subscription was found and removed.
        """
        return self._event_bus.unsubscribe(subscription_id)

    # ------------------------------------------------------------------
    # Plugin data store (per-plugin key-value storage)
    # ------------------------------------------------------------------

    def set_data(self, plugin_name: str, key: str, value: Any) -> None:
        """Store plugin-specific data.

        Args:
            plugin_name: The plugin's name.
            key:         Data key.
            value:       Data value.
        """
        if plugin_name not in self._plugin_data:
            self._plugin_data[plugin_name] = {}
        self._plugin_data[plugin_name][key] = value

    def get_data(
        self, plugin_name: str, key: str, default: Any = None
    ) -> Any:
        """Retrieve plugin-specific data.

        Args:
            plugin_name: The plugin's name.
            key:         Data key.
            default:     Default value if key not found.

        Returns:
            The stored value, or *default*.
        """
        return self._plugin_data.get(plugin_name, {}).get(key, default)

    def clear_data(self, plugin_name: str) -> None:
        """Remove all stored data for a plugin.

        Args:
            plugin_name: The plugin's name.
        """
        self._plugin_data.pop(plugin_name, None)

    # ------------------------------------------------------------------
    # Module option helpers (for plugin authors)
    # ------------------------------------------------------------------

    @staticmethod
    def create_option(
        name: str,
        description: str,
        option_type: OptionType = OptionType.STRING,
        required: bool = True,
        default: Any = None,
        choices: list[str] | None = None,
    ) -> ModuleOption:
        """Create a :class:`ModuleOption` instance.

        Convenience factory so plugin authors don't need to import
        :class:`ModuleOption` directly.
        """
        return ModuleOption(
            name=name,
            description=description,
            option_type=option_type,
            required=required,
            default=default,
            choices=choices,
        )

    # ------------------------------------------------------------------
    # Compatibility check
    # ------------------------------------------------------------------

    def check_compatibility(self, manifest: PluginManifest) -> list[str]:
        """Check whether a plugin manifest is compatible with this API.

        Args:
            manifest: The plugin's manifest.

        Returns:
            A list of compatibility issues (empty if compatible).
        """
        issues: list[str] = []

        # API version check
        if manifest.api_version and manifest.api_version != self.VERSION:
            issues.append(
                f"Plugin targets API v{manifest.api_version}, "
                f"but this framework provides v{self.VERSION}"
            )

        # Framework version check
        if manifest.min_winxploit_version and not self._version_satisfies(
            self._framework_version, manifest.min_winxploit_version
        ):
            issues.append(
                f"Plugin requires Winxploit >= {manifest.min_winxploit_version}, "
                f"but this is {self._framework_version}"
            )

        return issues

    @staticmethod
    def _version_satisfies(current: str, minimum: str) -> bool:
        """Check if *current* version satisfies the *minimum* requirement.

        Uses simple tuple comparison of version components.
        """
        def _parse(v: str) -> tuple[int, ...]:
            parts: list[int] = []
            for p in v.split("."):
                try:
                    parts.append(int(p))
                except ValueError:
                    parts.append(0)
            return tuple(parts)

        return _parse(current) >= _parse(minimum)

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<PluginAPI v{self.VERSION} "
            f"framework={self._framework_version} "
            f"modules={len(self._registered_modules)}>"
        )
