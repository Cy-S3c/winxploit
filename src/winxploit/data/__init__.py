"""
winxploit.data - Built-in Data Package
=======================================

Contains embedded databases, CVE catalogs, module mappings, and other
static reference data that ships with the Winxploit framework.

Key assets:

* **cve_database.json** -- Comprehensive Windows privilege-escalation CVE
  database covering 2020-2026 with 60+ real CVEs, severity ratings, affected
  builds, available exploit information, and Winxploit module mappings.
* **exploit_mappings.json** -- Maps CVEs, privileges, service misconfigurations,
  registry weaknesses, and scheduled-task issues to Winxploit escalation
  modules for the exploit-suggestion engine.
* **windows_builds.json** -- Maps Windows NT build numbers to human-readable
  OS names, codenames, release dates, and EOL status for systeminfo parsing.

These files are loaded as package data so they are always available
regardless of the installation method.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import importlib.resources
import json
from pathlib import Path
from typing import Final

# ---------------------------------------------------------------------------
# Locate the package data directory at import time
# ---------------------------------------------------------------------------

_DATA_PACKAGE: Final[str] = "winxploit.data"

DATA_DIR: Final[Path] = Path(__file__).parent
"""Absolute path to the ``winxploit/data/`` directory."""


def get_data_dir() -> Path:
    """Return the filesystem path to the built-in data directory.

    Uses :mod:`importlib.resources` for reliable resolution regardless
    of whether the package is installed in editable mode, as a wheel,
    or running from a source checkout.

    Returns:
        Absolute path to the ``winxploit/data/`` directory.
    """
    ref = importlib.resources.files(_DATA_PACKAGE)
    # importlib.resources.files() returns a Traversable; for filesystem
    # packages this is always a concrete Path.
    return Path(str(ref))


def get_data_file(filename: str) -> Path:
    """Return the full path to a specific file inside the data directory.

    Args:
        filename: Name of the data file (e.g. ``"cve_database.json"``).

    Returns:
        Absolute path to the requested file.

    Raises:
        FileNotFoundError: If the file does not exist in the data directory.
    """
    path = get_data_dir() / filename
    if not path.exists():
        raise FileNotFoundError(
            f"Data file '{filename}' not found in {get_data_dir()}"
        )
    return path


def get_data_path(filename: str) -> Path:
    """Get the full path to a data file.

    Convenience wrapper that resolves a filename relative to the built-in
    data directory.  Unlike :func:`get_data_file`, this does **not** raise
    if the file is missing -- it simply returns the computed path.

    Args:
        filename: Name of the data file (e.g. ``"exploit_mappings.json"``).

    Returns:
        Absolute :class:`~pathlib.Path` to the requested file.
    """
    return DATA_DIR / filename


def load_json(filename: str) -> dict | list:
    """Load a JSON data file from the data directory.

    Reads and deserialises a JSON file bundled with the package.

    Args:
        filename: Name of the JSON file (e.g. ``"cve_database.json"``).

    Returns:
        Parsed JSON content as a :class:`dict` or :class:`list`.

    Raises:
        FileNotFoundError: If *filename* does not exist in the data directory.
        json.JSONDecodeError: If the file contains invalid JSON.
    """
    filepath = get_data_path(filename)
    if not filepath.exists():
        raise FileNotFoundError(
            f"Data file '{filename}' not found in {DATA_DIR}"
        )
    with open(filepath, encoding="utf-8") as fh:
        return json.load(fh)


__all__: list[str] = [
    "DATA_DIR",
    "get_data_dir",
    "get_data_file",
    "get_data_path",
    "load_json",
]
