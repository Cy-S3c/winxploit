"""
winxploit.core.config - YAML-based Configuration Management
=============================================================

Provides the :class:`Config` singleton that loads settings from
``~/.winxploit/config.yaml``, merges them with built-in defaults, and
exposes a convenient dot-notation accessor (``config.get("opsec.profile")``).

Sections
--------
* **general** -- project-wide knobs (default workspace, colour toggle, etc.).
* **console** -- prompt style, history size, pager.
* **opsec**   -- default OPSEC profile, pre-flight checks toggle.
* **database** -- backend (sqlite / postgresql), connection strings, pool sizes.
* **transport** -- timeouts, retries, proxy settings.
* **logging** -- log level, file rotation, structured output.
"""

from __future__ import annotations

import copy
import logging
import os
from pathlib import Path
from typing import Any

import yaml

from winxploit.core.exceptions import ConfigError

logger = logging.getLogger("winxploit.core.config")

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

_WINXPLOIT_HOME: Path = Path(os.environ.get("WINXPLOIT_HOME", "~/.winxploit")).expanduser()

DEFAULT_CONFIG: dict[str, Any] = {
    "general": {
        "default_workspace": "default",
        "colour": True,
        "confirm_destructive": True,
        "auto_save": True,
        "banner": True,
        "timestamp_format": "%Y-%m-%d %H:%M:%S",
    },
    "console": {
        "prompt": "winxploit",
        "history_file": str(_WINXPLOIT_HOME / "history"),
        "history_size": 10_000,
        "pager": "less -R",
        "table_style": "rounded",
        "max_column_width": 80,
    },
    "opsec": {
        "profile": "balanced",
        "preflight_enabled": True,
        "max_opsec_rating": "high",
        "evasion_auto": False,
        "sleep_jitter_min": 0.0,
        "sleep_jitter_max": 0.0,
    },
    "database": {
        "backend": "sqlite",
        "sqlite_dir": str(_WINXPLOIT_HOME / "workspaces"),
        "postgresql_url": "postgresql+asyncpg://winxploit:winxploit@localhost:5432/winxploit",
        "pool_size": 5,
        "max_overflow": 10,
        "echo_sql": False,
    },
    "transport": {
        "timeout": 30,
        "retries": 2,
        "retry_delay": 3,
        "proxy": None,
        "smb_signing": True,
        "winrm_ssl": False,
        "winrm_port": 5985,
        "ssh_port": 22,
    },
    "logging": {
        "level": "INFO",
        "file": str(_WINXPLOIT_HOME / "logs" / "winxploit.log"),
        "max_bytes": 10_485_760,  # 10 MiB
        "backup_count": 5,
        "structured": False,
    },
}


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


class Config:
    """Hierarchical, dot-notation configuration backed by a YAML file.

    The configuration lifecycle:

    1. Start with the compiled-in :data:`DEFAULT_CONFIG`.
    2. Deep-merge the user's ``~/.winxploit/config.yaml`` on top.
    3. Expose values via :meth:`get` / :meth:`set` with dot-delimited keys.
    4. :meth:`save` persists the current state back to disk.

    Args:
        config_path: Override the default config file location.
    """

    def __init__(self, config_path: str | Path | None = None) -> None:
        self._path: Path = Path(config_path) if config_path else _WINXPLOIT_HOME / "config.yaml"
        self._data: dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
        self._loaded: bool = False

    # -- Loading / saving ----------------------------------------------------

    def load(self) -> None:
        """Load the YAML config file and deep-merge it into the defaults.

        If the file does not exist it is silently ignored (defaults apply).

        Raises:
            ConfigError: When the file exists but cannot be parsed.
        """
        if not self._path.exists():
            logger.info("No config file at %s -- using defaults", self._path)
            self._loaded = True
            return

        try:
            raw_text = self._path.read_text(encoding="utf-8")
            user_data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ConfigError(
                f"Failed to parse config file: {self._path}",
                details=str(exc),
            ) from exc
        except OSError as exc:
            raise ConfigError(
                f"Cannot read config file: {self._path}",
                details=str(exc),
            ) from exc

        if isinstance(user_data, dict):
            self._data = _deep_merge(self._data, user_data)

        self._loaded = True
        logger.info("Loaded configuration from %s", self._path)

    def save(self) -> None:
        """Persist the current configuration to disk.

        Creates parent directories if they do not exist.

        Raises:
            ConfigError: When the file cannot be written.
        """
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(
                yaml.dump(self._data, default_flow_style=False, sort_keys=False),
                encoding="utf-8",
            )
            logger.info("Configuration saved to %s", self._path)
        except OSError as exc:
            raise ConfigError(
                f"Cannot write config file: {self._path}",
                details=str(exc),
            ) from exc

    def ensure_loaded(self) -> None:
        """Load the config if it has not been loaded yet."""
        if not self._loaded:
            self.load()

    # -- Accessors -----------------------------------------------------------

    def get(self, key: str, default: Any = None) -> Any:
        """Retrieve a value using a dot-delimited key.

        Args:
            key:     e.g. ``"opsec.profile"`` or ``"database.backend"``.
            default: Returned when the key does not exist.

        Returns:
            The stored value, or *default*.

        Examples::

            config.get("opsec.profile")          # -> "balanced"
            config.get("transport.timeout")       # -> 30
            config.get("nonexistent", "fallback") # -> "fallback"
        """
        self.ensure_loaded()
        return _nested_get(self._data, key, default)

    def set(self, key: str, value: Any) -> None:
        """Set a value using a dot-delimited key.

        Intermediate dictionaries are created automatically.

        Args:
            key:   e.g. ``"opsec.profile"``.
            value: The value to store.

        Examples::

            config.set("opsec.profile", "stealth")
            config.set("transport.timeout", 60)
        """
        self.ensure_loaded()
        _nested_set(self._data, key, value)

    def delete(self, key: str) -> bool:
        """Remove a value using a dot-delimited key.

        Args:
            key: e.g. ``"transport.proxy"``.

        Returns:
            ``True`` if the key existed and was removed.
        """
        self.ensure_loaded()
        return _nested_delete(self._data, key)

    def section(self, name: str) -> dict[str, Any]:
        """Return a full top-level section as a dictionary.

        Args:
            name: Section name (e.g. ``"opsec"``).

        Returns:
            A shallow copy of the section dictionary, or empty dict.
        """
        self.ensure_loaded()
        sec = self._data.get(name)
        if isinstance(sec, dict):
            return dict(sec)
        return {}

    def reset(self, key: str | None = None) -> None:
        """Reset configuration to defaults.

        Args:
            key: If given, only that key is reset.  If ``None``, the entire
                 configuration is reset.
        """
        if key is None:
            self._data = copy.deepcopy(DEFAULT_CONFIG)
        else:
            default_val = _nested_get(DEFAULT_CONFIG, key)
            if default_val is not None:
                _nested_set(self._data, key, copy.deepcopy(default_val))

    def as_dict(self) -> dict[str, Any]:
        """Return a deep copy of the entire configuration."""
        self.ensure_loaded()
        return copy.deepcopy(self._data)

    # -- Dunder --------------------------------------------------------------

    def __repr__(self) -> str:
        return f"<Config path={self._path!s} loaded={self._loaded}>"

    def __contains__(self, key: str) -> bool:
        return _nested_get(self._data, key) is not None


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge *override* into a copy of *base*.

    Dictionaries are merged; all other types are overwritten.
    """
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _nested_get(data: dict[str, Any], key: str, default: Any = None) -> Any:
    """Traverse *data* along a dot-delimited *key*."""
    parts = key.split(".")
    current: Any = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return default
    return current


def _nested_set(data: dict[str, Any], key: str, value: Any) -> None:
    """Set a value in *data* along a dot-delimited *key*, creating dicts."""
    parts = key.split(".")
    current = data
    for part in parts[:-1]:
        if part not in current or not isinstance(current[part], dict):
            current[part] = {}
        current = current[part]
    current[parts[-1]] = value


def _nested_delete(data: dict[str, Any], key: str) -> bool:
    """Delete a value in *data* along a dot-delimited *key*."""
    parts = key.split(".")
    current = data
    for part in parts[:-1]:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False
    if isinstance(current, dict) and parts[-1] in current:
        del current[parts[-1]]
        return True
    return False
