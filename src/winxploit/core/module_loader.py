"""
winxploit.core.module_loader - Dynamic Module Loader
=====================================================

Discovers, validates, and registers Winxploit modules from:

1. The built-in ``winxploit/modules/`` package tree.
2. User-supplied custom modules in ``~/.winxploit/modules/custom/``.

Modules are keyed by their ``name`` attribute (e.g.
``"escalate/potato/godpotato"``) and can be searched / filtered by
category, OPSEC rating, required access, target OS, and more.

Hot-reload is supported: call :meth:`ModuleLoader.reload_module` with a
module name to re-import its source file and replace the registered class.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import logging
import os
import sys
from pathlib import Path
from types import ModuleType

from winxploit.core.exceptions import ModuleLoadError
from winxploit.core.module_base import BaseModule

logger = logging.getLogger("winxploit.core.module_loader")

_WINXPLOIT_HOME: Path = Path(
    os.environ.get("WINXPLOIT_HOME", "~/.winxploit")
).expanduser()
_CUSTOM_MODULES_DIR: Path = _WINXPLOIT_HOME / "modules" / "custom"


# ---------------------------------------------------------------------------
# ModuleRegistry entry
# ---------------------------------------------------------------------------


class _RegistryEntry:
    """Internal bookkeeping for a single registered module."""

    __slots__ = ("cls", "source_path", "python_module")

    def __init__(
        self,
        cls: type[BaseModule],
        source_path: Path | None,
        python_module: ModuleType | None,
    ) -> None:
        self.cls = cls
        self.source_path = source_path
        self.python_module = python_module


# ---------------------------------------------------------------------------
# ModuleLoader
# ---------------------------------------------------------------------------


class ModuleLoader:
    """Discovers, caches, and serves Winxploit module classes.

    Usage::

        loader = ModuleLoader()
        loader.load_builtin_modules()
        loader.load_custom_modules()

        mod_cls = loader.get("escalate/potato/godpotato")
        instance = mod_cls()
    """

    def __init__(self) -> None:
        self._registry: dict[str, _RegistryEntry] = {}

    # -- Loading (builtin) ---------------------------------------------------

    def load_builtin_modules(self, package_root: str | Path | None = None) -> int:
        """Walk the built-in ``winxploit.modules`` package and register all
        discovered :class:`BaseModule` subclasses.

        Args:
            package_root: Override the default modules package location.
                          Normally auto-detected from the installed package.

        Returns:
            Number of modules successfully registered.
        """
        if package_root is not None:
            root = Path(package_root)
        else:
            # Resolve relative to the winxploit package.
            import winxploit

            root = Path(winxploit.__file__).resolve().parent / "modules"

        if not root.is_dir():
            logger.warning("Built-in modules directory not found: %s", root)
            return 0

        return self._scan_directory(root, builtin=True)

    # -- Loading (custom) ----------------------------------------------------

    def load_custom_modules(self, custom_dir: str | Path | None = None) -> int:
        """Load user-supplied modules from the custom modules directory.

        Args:
            custom_dir: Override the default ``~/.winxploit/modules/custom/``
                        path.

        Returns:
            Number of modules successfully registered.
        """
        directory = Path(custom_dir) if custom_dir else _CUSTOM_MODULES_DIR
        if not directory.is_dir():
            logger.debug("Custom modules directory does not exist: %s", directory)
            return 0
        return self._scan_directory(directory, builtin=False)

    # -- Single-file loading -------------------------------------------------

    def load_file(self, file_path: str | Path) -> list[str]:
        """Import a single Python file and register any :class:`BaseModule`
        subclasses found within.

        Args:
            file_path: Absolute path to a ``.py`` file.

        Returns:
            List of module *names* registered from that file.

        Raises:
            ModuleLoadError: If the file cannot be imported.
        """
        path = Path(file_path).resolve()
        if not path.is_file() or path.suffix != ".py":
            raise ModuleLoadError(
                f"Not a Python file: {path}",
                module_path=str(path),
            )

        py_mod = self._import_path(path)
        registered: list[str] = []
        for cls in self._extract_module_classes(py_mod):
            self._register(cls, source_path=path, python_module=py_mod)
            registered.append(cls.name)
        return registered

    # -- Hot reload ----------------------------------------------------------

    def reload_module(self, name: str) -> type[BaseModule]:
        """Re-import the source file for a registered module and replace the
        cached class.

        This performs a fresh import from the original source path rather than
        using ``importlib.reload``, which avoids issues with dynamically
        generated module names and missing parent packages.

        Args:
            name: The module name (e.g. ``"escalate/potato/godpotato"``).

        Returns:
            The freshly-loaded module class.

        Raises:
            ModuleLoadError: If the module is not registered or cannot be
                reloaded.
        """
        entry = self._registry.get(name)
        if entry is None:
            raise ModuleLoadError(f"Module not registered: {name}", module_path=name)

        if entry.source_path is None:
            raise ModuleLoadError(
                f"Cannot reload module without a source path: {name}",
                module_path=name,
            )

        # Remove the old module from sys.modules so the fresh import is clean.
        if entry.python_module is not None:
            old_name = getattr(entry.python_module, "__name__", None)
            if old_name and old_name in sys.modules:
                del sys.modules[old_name]

        try:
            reloaded = self._import_path(entry.source_path)
        except ModuleLoadError:
            raise
        except Exception as exc:
            raise ModuleLoadError(
                f"Failed to reload module '{name}'",
                module_path=str(entry.source_path),
                details=str(exc),
            ) from exc

        for cls in self._extract_module_classes(reloaded):
            if cls.name == name:
                entry.cls = cls
                entry.python_module = reloaded
                logger.info("Hot-reloaded module '%s'", name)
                return cls

        raise ModuleLoadError(
            f"After reload, module '{name}' was not found in {entry.source_path}",
            module_path=str(entry.source_path),
        )

    # -- Retrieval -----------------------------------------------------------

    def get(self, name: str) -> type[BaseModule]:
        """Return the module class registered under *name*.

        Raises:
            ModuleLoadError: If the name is not registered.
        """
        entry = self._registry.get(name)
        if entry is None:
            raise ModuleLoadError(f"Module not found: {name}", module_path=name)
        return entry.cls

    def get_instance(self, name: str) -> BaseModule:
        """Return a fresh *instance* of the named module.

        Raises:
            ModuleLoadError: If the name is not registered.
        """
        cls = self.get(name)
        return cls()

    def __contains__(self, name: str) -> bool:
        return name in self._registry

    def __len__(self) -> int:
        return len(self._registry)

    # -- Search / filter -----------------------------------------------------

    def all_names(self) -> list[str]:
        """Return all registered module names, sorted."""
        return sorted(self._registry)

    def all_modules(self) -> list[type[BaseModule]]:
        """Return all registered module classes."""
        return [e.cls for e in self._registry.values()]

    def search(
        self,
        *,
        keyword: str | None = None,
        category: str | None = None,
        opsec_rating: str | None = None,
        required_access: str | None = None,
        target_os: str | None = None,
        mitre_technique: str | None = None,
        reliability: str | None = None,
        author: str | None = None,
    ) -> list[type[BaseModule]]:
        """Search modules by one or more filter criteria.

        All filters are combined with AND logic.  A ``None`` filter means
        "don't care".

        Args:
            keyword:          Substring search in name + description.
            category:         First path component (e.g. ``"escalate"``).
            opsec_rating:     Exact match on ``opsec_rating``.
            required_access:  Exact match on ``required_access``.
            target_os:        Substring match in any ``target_os`` entry.
            mitre_technique:  Exact match in ``mitre_attack`` list.
            reliability:      Exact match on ``reliability``.
            author:           Substring match in any ``authors`` entry.

        Returns:
            List of matching module classes.
        """
        results: list[type[BaseModule]] = []

        for entry in self._registry.values():
            cls = entry.cls

            if keyword is not None:
                kw = keyword.lower()
                if kw not in cls.name.lower() and kw not in cls.description.lower():
                    continue

            if category is not None:
                top = cls.name.split("/")[0] if "/" in cls.name else cls.name
                if top.lower() != category.lower():
                    continue

            if opsec_rating is not None and cls.opsec_rating.lower() != opsec_rating.lower():
                continue

            if required_access is not None and cls.required_access.lower() != required_access.lower():
                continue

            if target_os is not None:
                os_lower = target_os.lower()
                if not any(os_lower in t.lower() for t in cls.target_os):
                    continue

            if mitre_technique is not None and mitre_technique not in cls.mitre_attack:
                continue

            if reliability is not None and cls.reliability.lower() != reliability.lower():
                continue

            if author is not None:
                author_lower = author.lower()
                if not any(author_lower in a.lower() for a in cls.authors):
                    continue

            results.append(cls)

        return results

    def categories(self) -> list[str]:
        """Return a sorted list of unique top-level categories."""
        cats: set[str] = set()
        for name in self._registry:
            if "/" in name:
                cats.add(name.split("/")[0])
        return sorted(cats)

    # -- Internal helpers ----------------------------------------------------

    def _scan_directory(self, root: Path, *, builtin: bool) -> int:
        """Recursively scan *root* for ``.py`` files containing modules."""
        count = 0
        for py_file in sorted(root.rglob("*.py")):
            if py_file.name.startswith("_"):
                continue
            try:
                py_mod = self._import_path(py_file)
            except ModuleLoadError:
                logger.debug("Skipping non-importable file: %s", py_file)
                continue

            for cls in self._extract_module_classes(py_mod):
                self._register(cls, source_path=py_file, python_module=py_mod)
                count += 1

        label = "built-in" if builtin else "custom"
        logger.info("Loaded %d %s module(s) from %s", count, label, root)
        return count

    @staticmethod
    def _import_path(file_path: Path) -> ModuleType:
        """Import a Python file by filesystem path.

        Raises:
            ModuleLoadError: On import failure.
        """
        # Ensure the synthetic parent package exists so importlib.reload works.
        _parent_name = "winxploit._dynamic_"
        if _parent_name not in sys.modules:
            import types

            parent_mod = types.ModuleType(_parent_name)
            parent_mod.__path__ = []  # type: ignore[attr-defined]
            parent_mod.__package__ = _parent_name
            sys.modules[_parent_name] = parent_mod

        module_name = f"winxploit._dynamic_.{file_path.stem}_{id(file_path)}"
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise ModuleLoadError(
                f"Cannot create import spec for {file_path}",
                module_path=str(file_path),
            )
        py_mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = py_mod
        try:
            spec.loader.exec_module(py_mod)
        except Exception as exc:
            sys.modules.pop(module_name, None)
            raise ModuleLoadError(
                f"Import failed for {file_path}",
                module_path=str(file_path),
                details=str(exc),
            ) from exc
        return py_mod

    @staticmethod
    def _extract_module_classes(py_mod: ModuleType) -> list[type[BaseModule]]:
        """Return all concrete :class:`BaseModule` subclasses in *py_mod*."""
        classes: list[type[BaseModule]] = []
        for _attr_name, obj in inspect.getmembers(py_mod, inspect.isclass):
            if (
                issubclass(obj, BaseModule)
                and obj is not BaseModule
                and not inspect.isabstract(obj)
                and getattr(obj, "name", "")
            ):
                classes.append(obj)
        return classes

    def _register(
        self,
        cls: type[BaseModule],
        *,
        source_path: Path | None,
        python_module: ModuleType | None,
    ) -> None:
        """Add a module class to the registry, warning on name collision."""
        name = cls.name
        if not name:
            logger.warning("Skipping module class %s with empty name", cls)
            return
        if name in self._registry:
            existing = self._registry[name].cls
            logger.warning(
                "Module name conflict: '%s' already registered by %s, "
                "overwriting with %s",
                name,
                existing,
                cls,
            )
        self._registry[name] = _RegistryEntry(
            cls=cls,
            source_path=source_path,
            python_module=python_module,
        )
        logger.debug("Registered module '%s' (%s)", name, cls.__name__)

    def __repr__(self) -> str:
        return f"<ModuleLoader modules={len(self._registry)}>"
