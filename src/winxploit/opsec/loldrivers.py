"""
winxploit.opsec.loldrivers - LOLDrivers Integration
====================================================

Provides a local database of vulnerable Windows kernel drivers sourced
from the `LOLDrivers <https://www.loldrivers.io>`_ project.  The
:class:`DriverMatcher` cross-references drivers loaded on a live target
against this database to identify BYOVD (Bring Your Own Vulnerable
Driver) candidates that can be exploited for kernel-mode code execution
or AV/EDR disabling.

Usage::

    from winxploit.opsec.loldrivers import LOLDriversDB, DriverMatcher

    db = LOLDriversDB()
    matcher = DriverMatcher(db)

    # loaded_drivers comes from target enumeration
    report = matcher.match(loaded_drivers)
    if report.has_byovd_targets:
        for candidate in report.candidates:
            print(candidate.driver.name, candidate.exploitability)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_DB_FILE: Final[str] = "loldrivers_db.json"

# Confidence thresholds for different match methods.
_CONFIDENCE_HASH_EXACT: Final[float] = 1.0
_CONFIDENCE_NAME_VERSION: Final[float] = 0.80
_CONFIDENCE_NAME_ONLY: Final[float] = 0.50
_CONFIDENCE_NAME_PARTIAL: Final[float] = 0.30

# Exploitability criteria: drivers that provide these capabilities
# are considered highly exploitable for privilege escalation.
_HIGH_EXPLOIT_KEYWORDS: Final[frozenset[str]] = frozenset({
    "arbitrary kernel",
    "physical memory",
    "kernel memory read/write",
    "kernel read/write",
    "direct hardware access",
    "arbitrary read/write",
    "msr read/write",
    "raw disk access",
    "i/o port access",
    "process memory read/write",
    "code injection",
})

_MEDIUM_EXPLOIT_KEYWORDS: Final[frozenset[str]] = frozenset({
    "i/o port",
    "pci configuration",
    "terminate",
    "kill",
    "protected process",
    "bios",
    "flash",
})


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LOLDriver:
    """Represents a single vulnerable driver from the LOLDrivers database.

    Attributes
    ----------
    name:
        Driver filename (e.g. ``"RTCore64.sys"``).
    sha256:
        SHA256 hash of the known vulnerable binary.
    description:
        Human-readable description of the vulnerability.
    author:
        Original driver author or publisher.
    category:
        Classification -- ``"vulnerable"`` or ``"malicious"``.
    commands:
        Example exploitation commands or techniques.
    detection_rules:
        YARA / Sigma rule snippets for detecting this driver.
    resources:
        Reference URLs (LOLDrivers, vendor advisories, etc.).
    known_vulnerable_versions:
        List of version strings known to be vulnerable.
    signer:
        Code-signing certificate subject name.
    """

    name: str
    sha256: str
    description: str = ""
    author: str = ""
    category: str = "vulnerable"
    commands: tuple[str, ...] = ()
    detection_rules: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    known_vulnerable_versions: tuple[str, ...] = ()
    signer: str = ""

    def __str__(self) -> str:
        return (
            f"{self.name} [{self.category}] "
            f"by {self.author or 'unknown'} "
            f"(signer: {self.signer or 'unknown'})"
        )


@dataclass
class BYOVDCandidate:
    """A driver loaded on the target that matches the LOLDrivers database.

    Attributes
    ----------
    driver:
        The matching :class:`LOLDriver` entry from the database.
    match_method:
        How the match was established -- ``"hash"``, ``"name"``,
        or ``"version"``.
    confidence:
        Confidence score between 0.0 (very uncertain) and 1.0
        (exact match by hash).
    loaded_path:
        Filesystem path where the driver is loaded on the target.
    exploitability:
        Assessment of how easily the driver can be exploited --
        ``"high"``, ``"medium"``, or ``"low"``.
    notes:
        Additional context or warnings about this candidate.
    """

    driver: LOLDriver
    match_method: str
    confidence: float
    loaded_path: str = ""
    exploitability: str = "medium"
    notes: str = ""

    def __str__(self) -> str:
        return (
            f"{self.driver.name} "
            f"[{self.match_method}, confidence={self.confidence:.0%}] "
            f"exploitability={self.exploitability}"
        )


@dataclass
class BYOVDReport:
    """Results of matching loaded drivers against the LOLDrivers database.

    Attributes
    ----------
    candidates:
        List of drivers on the target that match known vulnerable drivers.
    total_drivers_checked:
        Total number of loaded drivers that were checked.
    vulnerable_found:
        Number of vulnerable drivers identified.
    """

    candidates: list[BYOVDCandidate] = field(default_factory=list)
    total_drivers_checked: int = 0
    vulnerable_found: int = 0

    @property
    def has_byovd_targets(self) -> bool:
        """Return ``True`` if at least one BYOVD candidate was found."""
        return len(self.candidates) > 0

    @property
    def high_confidence_candidates(self) -> list[BYOVDCandidate]:
        """Return candidates with confidence >= 0.80."""
        return [c for c in self.candidates if c.confidence >= 0.80]

    @property
    def highly_exploitable(self) -> list[BYOVDCandidate]:
        """Return candidates rated as highly exploitable."""
        return [c for c in self.candidates if c.exploitability == "high"]

    def __str__(self) -> str:
        lines: list[str] = [
            f"BYOVD Report: {self.vulnerable_found} vulnerable of "
            f"{self.total_drivers_checked} checked",
        ]
        for candidate in self.candidates:
            lines.append(f"  {candidate}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# LOLDriversDB
# ---------------------------------------------------------------------------

class LOLDriversDB:
    """Local database of vulnerable drivers from the LOLDrivers project.

    The database is loaded from a JSON file at init time and provides
    multiple lookup methods (by hash, filename, signer).

    Parameters
    ----------
    db_path:
        Path to a custom ``loldrivers_db.json`` file.  When ``None``,
        the built-in database shipped with Winxploit is used.
    """

    def __init__(self, db_path: str | None = None) -> None:
        self._drivers: list[LOLDriver] = []
        self._hash_index: dict[str, LOLDriver] = {}
        self._name_index: dict[str, list[LOLDriver]] = {}
        self._signer_index: dict[str, list[LOLDriver]] = {}
        self._load_database(db_path)

    # ------------------------------------------------------------------
    # Database loading
    # ------------------------------------------------------------------

    def _load_database(self, path: str | None) -> None:
        """Load the LOLDrivers JSON database and build lookup indices.

        Indices are built for O(1) hash lookup, O(1) filename lookup,
        and O(1) signer lookup.

        Parameters
        ----------
        path:
            Optional path to a custom database file.
        """
        if path is not None:
            db_path = Path(path)
        else:
            from winxploit.data import get_data_file
            db_path = get_data_file(_DEFAULT_DB_FILE)

        logger.debug("Loading LOLDrivers database from %s", db_path)

        with open(db_path, encoding="utf-8") as fh:
            data: dict[str, Any] = json.load(fh)

        for entry in data.get("drivers", []):
            driver = LOLDriver(
                name=entry.get("name", ""),
                sha256=entry.get("sha256", "").lower(),
                description=entry.get("description", ""),
                author=entry.get("author", ""),
                category=entry.get("category", "vulnerable"),
                commands=tuple(entry.get("commands", [])),
                detection_rules=tuple(entry.get("detection_rules", [])),
                resources=tuple(entry.get("resources", [])),
                known_vulnerable_versions=tuple(
                    entry.get("known_vulnerable_versions", [])
                ),
                signer=entry.get("signer", ""),
            )
            self._drivers.append(driver)

            # Hash index (lowercase sha256 -> driver).
            if driver.sha256:
                self._hash_index[driver.sha256] = driver

            # Name index (lowercase filename -> list of drivers).
            name_lower = driver.name.lower()
            self._name_index.setdefault(name_lower, []).append(driver)
            # Also index without .sys extension.
            if name_lower.endswith(".sys"):
                base_name = name_lower[:-4]
                self._name_index.setdefault(base_name, []).append(driver)

            # Signer index (lowercase signer -> list of drivers).
            if driver.signer:
                signer_lower = driver.signer.lower()
                self._signer_index.setdefault(signer_lower, []).append(driver)

        logger.info(
            "LOLDrivers database loaded: %d drivers, %d unique hashes, "
            "%d unique names, %d unique signers",
            len(self._drivers),
            len(self._hash_index),
            len(self._name_index),
            len(self._signer_index),
        )

    # ------------------------------------------------------------------
    # Lookup methods
    # ------------------------------------------------------------------

    def search_by_hash(self, sha256: str) -> LOLDriver | None:
        """Look up a driver by its SHA256 hash.

        This is the most reliable identification method as it uniquely
        identifies a specific vulnerable binary.

        Parameters
        ----------
        sha256:
            The SHA256 hash to search for (case-insensitive).

        Returns
        -------
        LOLDriver or None
            The matching driver entry, or ``None`` if not found.
        """
        return self._hash_index.get(sha256.lower().strip())

    def search_by_name(self, filename: str) -> list[LOLDriver]:
        """Look up drivers by filename.

        Multiple entries may be returned if different versions of the
        same driver are in the database.

        Parameters
        ----------
        filename:
            Driver filename to search for (case-insensitive).
            May or may not include the ``.sys`` extension.

        Returns
        -------
        list[LOLDriver]
            All matching driver entries.
        """
        key = filename.lower().strip()
        return list(self._name_index.get(key, []))

    def search_by_signer(self, signer: str) -> list[LOLDriver]:
        """Find all vulnerable drivers from a specific code signer.

        Parameters
        ----------
        signer:
            The code-signing certificate subject name (case-insensitive).
            Partial matches are supported -- the search checks if the
            query is a substring of the signer field.

        Returns
        -------
        list[LOLDriver]
            All matching driver entries.
        """
        query_lower = signer.lower().strip()

        # Try exact match first.
        exact = self._signer_index.get(query_lower)
        if exact:
            return list(exact)

        # Fallback to substring match across all signers.
        results: list[LOLDriver] = []
        seen_hashes: set[str] = set()
        for signer_key, drivers in self._signer_index.items():
            if query_lower in signer_key:
                for drv in drivers:
                    if drv.sha256 not in seen_hashes:
                        seen_hashes.add(drv.sha256)
                        results.append(drv)

        return results

    def search_by_category(self, category: str) -> list[LOLDriver]:
        """Find all drivers of a specific category.

        Parameters
        ----------
        category:
            The category to filter by (e.g. ``"vulnerable"`` or
            ``"malicious"``).

        Returns
        -------
        list[LOLDriver]
            All drivers matching the given category.
        """
        cat_lower = category.lower().strip()
        return [d for d in self._drivers if d.category.lower() == cat_lower]

    def search_by_keyword(self, keyword: str) -> list[LOLDriver]:
        """Search driver descriptions for a keyword.

        Parameters
        ----------
        keyword:
            Term to search for in driver descriptions (case-insensitive).

        Returns
        -------
        list[LOLDriver]
            Drivers whose description contains the keyword.
        """
        kw_lower = keyword.lower().strip()
        return [
            d for d in self._drivers
            if kw_lower in d.description.lower()
        ]

    @property
    def total_entries(self) -> int:
        """Return the total number of drivers in the database."""
        return len(self._drivers)

    @property
    def all_drivers(self) -> list[LOLDriver]:
        """Return a copy of all drivers in the database."""
        return list(self._drivers)

    @property
    def all_hashes(self) -> list[str]:
        """Return all SHA256 hashes in the database."""
        return [d.sha256 for d in self._drivers if d.sha256]

    @property
    def all_names(self) -> list[str]:
        """Return all driver filenames in the database."""
        return [d.name for d in self._drivers]

    @property
    def all_signers(self) -> list[str]:
        """Return all unique signers in the database."""
        return list({d.signer for d in self._drivers if d.signer})


# ---------------------------------------------------------------------------
# DriverMatcher
# ---------------------------------------------------------------------------

class DriverMatcher:
    """Cross-references loaded drivers against the LOLDrivers database.

    Employs a multi-stage matching strategy:

    1. **Hash match** (confidence 1.0) -- exact SHA256 match.
    2. **Name + version match** (confidence 0.80) -- filename matches
       and the driver version is in the known vulnerable list.
    3. **Name-only match** (confidence 0.50) -- filename matches but
       version cannot be verified.
    4. **Partial name match** (confidence 0.30) -- the driver filename
       contains a known vulnerable driver name as a substring.

    Parameters
    ----------
    loldrivers_db:
        An initialised :class:`LOLDriversDB` instance.
    """

    def __init__(self, loldrivers_db: LOLDriversDB) -> None:
        self._db: LOLDriversDB = loldrivers_db

    def match(self, loaded_drivers: list[dict[str, Any]]) -> BYOVDReport:
        """Match loaded drivers against the LOLDrivers database.

        Each entry in *loaded_drivers* should be a dict with at least
        some of the following keys:

        - ``name`` (str): Driver filename.
        - ``path`` (str): Full path on the target.
        - ``sha256`` (str): SHA256 hash of the driver file.
        - ``version`` (str): File version string.
        - ``signer`` (str): Code-signing certificate subject.

        Parameters
        ----------
        loaded_drivers:
            List of driver information dicts from target enumeration.

        Returns
        -------
        BYOVDReport
            Report with all BYOVD candidates and summary statistics.
        """
        candidates: list[BYOVDCandidate] = []
        seen_names: set[str] = set()

        for drv_info in loaded_drivers:
            drv_name: str = drv_info.get("name", "")
            drv_hash: str = drv_info.get("sha256", "")
            drv_path: str = drv_info.get("path", "")
            drv_version: str = drv_info.get("version", "")

            # Strategy 1: Exact hash match (highest confidence).
            if drv_hash:
                match = self._db.search_by_hash(drv_hash)
                if match and match.name not in seen_names:
                    seen_names.add(match.name)
                    candidates.append(
                        BYOVDCandidate(
                            driver=match,
                            match_method="hash",
                            confidence=_CONFIDENCE_HASH_EXACT,
                            loaded_path=drv_path,
                            exploitability=self._assess_exploitability(match),
                            notes=f"Exact SHA256 hash match: {drv_hash[:16]}...",
                        )
                    )
                    continue  # Hash match is definitive; skip further checks.

            # Strategy 2 & 3: Name-based matching.
            if drv_name:
                name_matches = self._db.search_by_name(drv_name)
                if name_matches:
                    for lol_driver in name_matches:
                        if lol_driver.name in seen_names:
                            continue
                        seen_names.add(lol_driver.name)

                        # Check if version is in known vulnerable list.
                        if (
                            drv_version
                            and lol_driver.known_vulnerable_versions
                            and drv_version in lol_driver.known_vulnerable_versions
                        ):
                            candidates.append(
                                BYOVDCandidate(
                                    driver=lol_driver,
                                    match_method="name+version",
                                    confidence=_CONFIDENCE_NAME_VERSION,
                                    loaded_path=drv_path,
                                    exploitability=self._assess_exploitability(
                                        lol_driver
                                    ),
                                    notes=(
                                        f"Filename match with vulnerable "
                                        f"version {drv_version}"
                                    ),
                                )
                            )
                        else:
                            candidates.append(
                                BYOVDCandidate(
                                    driver=lol_driver,
                                    match_method="name",
                                    confidence=_CONFIDENCE_NAME_ONLY,
                                    loaded_path=drv_path,
                                    exploitability=self._assess_exploitability(
                                        lol_driver
                                    ),
                                    notes=(
                                        "Filename match only. "
                                        "Version verification recommended."
                                    ),
                                )
                            )
                    continue

                # Strategy 4: Partial name match.
                partial_matches = self._partial_name_search(drv_name)
                for lol_driver in partial_matches:
                    if lol_driver.name in seen_names:
                        continue
                    seen_names.add(lol_driver.name)
                    candidates.append(
                        BYOVDCandidate(
                            driver=lol_driver,
                            match_method="partial_name",
                            confidence=_CONFIDENCE_NAME_PARTIAL,
                            loaded_path=drv_path,
                            exploitability=self._assess_exploitability(lol_driver),
                            notes=(
                                f"Partial filename match: '{drv_name}' "
                                f"may be related to '{lol_driver.name}'. "
                                f"Manual verification required."
                            ),
                        )
                    )

        # Sort candidates by confidence (descending), then by exploitability.
        exploit_order = {"high": 0, "medium": 1, "low": 2}
        candidates.sort(
            key=lambda c: (-c.confidence, exploit_order.get(c.exploitability, 3))
        )

        report = BYOVDReport(
            candidates=candidates,
            total_drivers_checked=len(loaded_drivers),
            vulnerable_found=len(candidates),
        )

        if report.has_byovd_targets:
            logger.info(
                "BYOVD matching: %d vulnerable drivers found out of %d checked",
                report.vulnerable_found,
                report.total_drivers_checked,
            )
            for candidate in candidates:
                logger.info(
                    "  BYOVD candidate: %s (method=%s, confidence=%.0f%%, "
                    "exploitability=%s)",
                    candidate.driver.name,
                    candidate.match_method,
                    candidate.confidence * 100,
                    candidate.exploitability,
                )
        else:
            logger.info(
                "BYOVD matching: no vulnerable drivers found in %d checked",
                report.total_drivers_checked,
            )

        return report

    def _partial_name_search(self, filename: str) -> list[LOLDriver]:
        """Search for drivers whose names partially overlap with the given filename.

        This catches cases where the loaded driver has a slightly
        different name (e.g. ``RTCore64_alt.sys`` matching ``RTCore64.sys``).

        Parameters
        ----------
        filename:
            The driver filename from the target.

        Returns
        -------
        list[LOLDriver]
            Drivers with partially matching names.
        """
        results: list[LOLDriver] = []
        query = filename.lower().replace(".sys", "")

        if len(query) < 4:
            return results  # Too short for reliable partial matching.

        for driver in self._db.all_drivers:
            driver_base = driver.name.lower().replace(".sys", "")
            if len(driver_base) < 4:
                continue
            # Check if either name is a substring of the other.
            if query in driver_base or driver_base in query:
                results.append(driver)

        return results

    @staticmethod
    def _assess_exploitability(driver: LOLDriver) -> str:
        """Assess the exploitability of a vulnerable driver.

        Examines the driver's description for keywords that indicate
        the severity of the vulnerability and the ease of exploitation.

        Parameters
        ----------
        driver:
            The LOLDriver entry to assess.

        Returns
        -------
        str
            ``"high"``, ``"medium"``, or ``"low"``.
        """
        desc_lower = driver.description.lower()

        # Check for high-exploitability indicators.
        for keyword in _HIGH_EXPLOIT_KEYWORDS:
            if keyword in desc_lower:
                return "high"

        # Check for medium-exploitability indicators.
        for keyword in _MEDIUM_EXPLOIT_KEYWORDS:
            if keyword in desc_lower:
                return "medium"

        return "low"

    def get_exploitation_commands(self, driver_name: str) -> list[str]:
        """Return exploitation commands for a driver by name.

        Parameters
        ----------
        driver_name:
            The driver filename to look up.

        Returns
        -------
        list[str]
            List of exploitation commands, or empty list if not found.
        """
        matches = self._db.search_by_name(driver_name)
        if not matches:
            return []
        return list(matches[0].commands)

    def get_detection_rules(self, driver_name: str) -> list[str]:
        """Return detection rules (YARA/Sigma) for a driver by name.

        Parameters
        ----------
        driver_name:
            The driver filename to look up.

        Returns
        -------
        list[str]
            List of detection rule snippets, or empty list if not found.
        """
        matches = self._db.search_by_name(driver_name)
        if not matches:
            return []
        return list(matches[0].detection_rules)
