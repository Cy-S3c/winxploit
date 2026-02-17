"""
winxploit.modules.auxiliary.crack.wordlist_manager - Wordlist Manager
======================================================================

Provides both a utility class (:class:`WordlistManager`) and a module
wrapper (:class:`WordlistManagerModule`) for managing wordlists and rule
files used in offline password cracking operations.

The :class:`WordlistManager` is a standalone utility that can be used
by other modules (e.g. ``auxiliary/crack/hashcat``, ``auxiliary/crack/john``)
to discover, register, combine, and generate wordlists.  It handles:

* **Discovery**: Automatically locates wordlists in well-known paths
  (``/usr/share/wordlists/``, ``/usr/share/seclists/``, ``~/.winxploit/wordlists/``).
* **Registration**: Tracks user-added wordlists with metadata.
* **Statistics**: Computes line counts, file sizes, and estimated cracking
  throughput at given hash rates.
* **Rule management**: Discovers and tracks Hashcat ``.rule`` and John
  rule files.
* **Generation**: Creates targeted wordlists from gathered intelligence
  (company names, usernames, dates, keywords) using common password
  construction patterns.
* **Combination**: Merges and deduplicates multiple wordlists into a
  single file.

The :class:`WordlistManagerModule` is a :class:`BaseModule` wrapper that
exposes these operations via the standard module interface with
``list``/``add``/``remove``/``generate``/``stats`` actions.

This is a **local-only** module.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
)
from winxploit.core.module_result import (
    Artifact,
    ArtifactAction,
    ArtifactType,
    CheckResult,
    ModuleResult,
)
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Well-known wordlist directories.
DEFAULT_WORDLIST_DIRS: list[str] = [
    "/usr/share/wordlists",
    "/usr/share/seclists",
    "/usr/share/seclists/Passwords",
    "/usr/share/seclists/Usernames",
    "/opt/wordlists",
]

#: Winxploit-specific wordlist directory.
WINXPLOIT_WORDLIST_DIR = os.path.expanduser("~/.winxploit/wordlists")

#: Well-known wordlist files.
WELL_KNOWN_WORDLISTS: dict[str, str] = {
    "rockyou": "/usr/share/wordlists/rockyou.txt",
    "rockyou2024": "/usr/share/wordlists/rockyou2024.txt",
    "darkweb2017-top10000": "/usr/share/seclists/Passwords/darkweb2017-top10000.txt",
    "xato-net-10-million": "/usr/share/seclists/Passwords/xato-net-10-million-passwords.txt",
    "common-credentials-500": "/usr/share/seclists/Passwords/Common-Credentials/top-passwords-shortlist.txt",
}

#: Well-known Hashcat rule files.
HASHCAT_RULE_DIRS: list[str] = [
    "/usr/share/hashcat/rules",
    "/usr/local/share/hashcat/rules",
    "/opt/hashcat/rules",
]

#: Default rule files.
DEFAULT_RULES: dict[str, str] = {
    "best64": "best64.rule",
    "rockyou-30000": "rockyou-30000.rule",
    "dive": "dive.rule",
    "toggles1": "toggles1.rule",
    "d3ad0ne": "d3ad0ne.rule",
    "InsidePro-PasswordsPro": "InsidePro-PasswordsPro.rule",
    "T0XlC": "T0XlC.rule",
    "OneRuleToRuleThemAll": "OneRuleToRuleThemAll.rule",
}

#: Common password patterns used for targeted wordlist generation.
YEAR_SUFFIXES: list[str] = [
    "2020", "2021", "2022", "2023", "2024", "2025", "2026",
]
COMMON_SEPARATORS: list[str] = ["", "!", "@", "#", "$", ".", "_", "-", "1"]
COMMON_SUFFIXES: list[str] = [
    "", "1", "12", "123", "1234", "!", "@", "#", "$",
    "2024", "2025", "2026",
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12",
]
LEET_MAP: dict[str, str] = {
    "a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7",
    "A": "@", "E": "3", "I": "1", "O": "0", "S": "$", "T": "7",
}


# ---------------------------------------------------------------------------
# Utility class (not a BaseModule)
# ---------------------------------------------------------------------------


class WordlistManager:
    """Manage wordlists and rule files for offline cracking operations.

    This is a standalone utility class that can be instantiated and used
    by other modules or directly by framework components.  It maintains
    a registry of known wordlists and provides methods for discovery,
    statistics, generation, and combination.

    Attributes:
        wordlist_dir: The primary directory for storing custom wordlists.
        registry:     In-memory registry of known wordlists.
    """

    def __init__(
        self,
        wordlist_dir: str | None = None,
    ) -> None:
        """Initialise the wordlist manager.

        Args:
            wordlist_dir: Custom directory for storing wordlists.
                Defaults to ``~/.winxploit/wordlists/``.
        """
        self.wordlist_dir = wordlist_dir or WINXPLOIT_WORDLIST_DIR
        self.registry: dict[str, dict[str, Any]] = {}
        self._discover_wordlists()

    # -- Discovery -----------------------------------------------------------

    def _discover_wordlists(self) -> None:
        """Scan well-known directories and populate the registry."""
        # Add well-known wordlists
        for name, path in WELL_KNOWN_WORDLISTS.items():
            if Path(path).exists():
                self.registry[name] = {
                    "name": name,
                    "path": path,
                    "source": "system",
                    "discovered": True,
                }

        # Scan wordlist directories for .txt files
        search_dirs = DEFAULT_WORDLIST_DIRS + [self.wordlist_dir]
        for directory in search_dirs:
            dir_path = Path(directory)
            if not dir_path.exists() or not dir_path.is_dir():
                continue

            try:
                for item in dir_path.iterdir():
                    if item.is_file() and item.suffix in (".txt", ".lst", ".dict"):
                        name = item.stem
                        if name not in self.registry:
                            self.registry[name] = {
                                "name": name,
                                "path": str(item),
                                "source": directory,
                                "discovered": True,
                            }
            except PermissionError:
                continue

        # Load custom registry from disk
        registry_file = Path(self.wordlist_dir) / "registry.json"
        if registry_file.exists():
            try:
                with open(registry_file, encoding="utf-8") as fh:
                    custom = json.load(fh)
                    for name, entry in custom.items():
                        if Path(entry.get("path", "")).exists():
                            self.registry[name] = entry
            except (OSError, json.JSONDecodeError):
                pass

    def discover_rules(self) -> dict[str, str]:
        """Discover available Hashcat rule files.

        Returns:
            A dictionary mapping rule name to file path.
        """
        rules: dict[str, str] = {}

        for rule_dir in HASHCAT_RULE_DIRS:
            dir_path = Path(rule_dir)
            if not dir_path.exists():
                continue

            try:
                for item in dir_path.iterdir():
                    if item.is_file() and item.suffix == ".rule":
                        name = item.stem
                        rules[name] = str(item)
            except PermissionError:
                continue

        return rules

    # -- Registration --------------------------------------------------------

    def add_wordlist(
        self,
        name: str,
        path: str,
        copy: bool = False,
    ) -> dict[str, Any]:
        """Register a wordlist in the manager.

        Args:
            name: A friendly name for the wordlist.
            path: Filesystem path to the wordlist file.
            copy: If ``True``, copy the file into the managed directory.

        Returns:
            The registry entry for the added wordlist.

        Raises:
            FileNotFoundError: If the path does not exist.
        """
        src_path = Path(path)
        if not src_path.exists():
            raise FileNotFoundError(f"Wordlist file not found: {path}")

        if copy:
            dest_dir = Path(self.wordlist_dir)
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest_path = dest_dir / src_path.name
            shutil.copy2(str(src_path), str(dest_path))
            final_path = str(dest_path)
        else:
            final_path = str(src_path.resolve())

        entry = {
            "name": name,
            "path": final_path,
            "source": "user",
            "added": datetime.now(UTC).isoformat(),
            "discovered": False,
        }
        self.registry[name] = entry
        self._save_registry()
        return entry

    def remove_wordlist(self, name: str, delete_file: bool = False) -> bool:
        """Remove a wordlist from the registry.

        Args:
            name:        The wordlist name to remove.
            delete_file: If ``True``, also delete the file from disk.

        Returns:
            ``True`` if the wordlist was found and removed.
        """
        if name not in self.registry:
            return False

        entry = self.registry.pop(name)

        if delete_file:
            path = Path(entry.get("path", ""))
            if path.exists() and str(path).startswith(self.wordlist_dir):
                with contextlib.suppress(OSError):
                    path.unlink()

        self._save_registry()
        return True

    def _save_registry(self) -> None:
        """Persist the custom (non-discovered) registry entries to disk."""
        registry_file = Path(self.wordlist_dir) / "registry.json"
        registry_file.parent.mkdir(parents=True, exist_ok=True)

        custom = {
            name: entry
            for name, entry in self.registry.items()
            if not entry.get("discovered", False)
        }

        try:
            with open(registry_file, "w", encoding="utf-8") as fh:
                json.dump(custom, fh, indent=2, default=str)
        except OSError:
            pass

    # -- Statistics ----------------------------------------------------------

    def get_stats(self, name: str) -> dict[str, Any] | None:
        """Get statistics for a registered wordlist.

        Args:
            name: The wordlist name.

        Returns:
            A dictionary with ``line_count``, ``size_bytes``,
            ``size_human``, and ``path`` keys, or ``None`` if not found.
        """
        entry = self.registry.get(name)
        if not entry:
            return None

        path = Path(entry["path"])
        if not path.exists():
            return None

        size = path.stat().st_size
        line_count = 0
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for _ in fh:
                    line_count += 1
        except OSError:
            pass

        return {
            "name": name,
            "path": str(path),
            "line_count": line_count,
            "size_bytes": size,
            "size_human": self._human_size(size),
        }

    def list_wordlists(self) -> list[dict[str, Any]]:
        """List all registered wordlists with basic info.

        Returns:
            A list of dictionaries with ``name``, ``path``, ``source``,
            and ``exists`` keys.
        """
        result: list[dict[str, Any]] = []
        for name, entry in sorted(self.registry.items()):
            path = Path(entry.get("path", ""))
            result.append({
                "name": name,
                "path": str(path),
                "source": entry.get("source", "unknown"),
                "exists": path.exists(),
            })
        return result

    # -- Generation ----------------------------------------------------------

    def generate_targeted(
        self,
        keywords: list[str],
        output_path: str | None = None,
    ) -> str:
        """Generate a targeted wordlist from keywords and common patterns.

        Creates password candidates by combining the provided keywords
        (company names, usernames, product names, etc.) with common
        password construction patterns:

        * Base word + year suffixes (2020-2026)
        * Base word + common suffixes (!, @, #, 123, etc.)
        * Capitalisation variants (lower, upper, title, toggle)
        * Leet speak substitutions
        * Concatenation of keyword pairs

        Args:
            keywords:    List of seed keywords.
            output_path: Destination file path.  If ``None``, a temporary
                file in the managed wordlist directory is used.

        Returns:
            The path to the generated wordlist file.
        """
        if not output_path:
            dest_dir = Path(self.wordlist_dir)
            dest_dir.mkdir(parents=True, exist_ok=True)
            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            output_path = str(dest_dir / f"targeted_{timestamp}.txt")

        candidates: set[str] = set()

        for keyword in keywords:
            keyword = keyword.strip()
            if not keyword:
                continue

            # Base variants
            variants = self._generate_case_variants(keyword)

            for variant in variants:
                candidates.add(variant)

                # Append common suffixes
                for suffix in COMMON_SUFFIXES:
                    candidates.add(f"{variant}{suffix}")

                # Prepend common prefixes
                for prefix in ["!", "@", "#", "1", "123"]:
                    candidates.add(f"{prefix}{variant}")

                # Year combinations
                for year in YEAR_SUFFIXES:
                    candidates.add(f"{variant}{year}")
                    candidates.add(f"{variant}@{year}")
                    candidates.add(f"{variant}!{year}")
                    candidates.add(f"{variant}#{year}")
                    candidates.add(f"{year}{variant}")

            # Leet speak
            leet = self._leet_speak(keyword)
            if leet != keyword.lower():
                candidates.add(leet)
                for suffix in COMMON_SUFFIXES[:8]:
                    candidates.add(f"{leet}{suffix}")

        # Keyword pair combinations (limited to avoid explosion)
        if len(keywords) >= 2 and len(keywords) <= 10:
            for kw1, kw2 in itertools.permutations(keywords[:5], 2):
                kw1 = kw1.strip()
                kw2 = kw2.strip()
                if kw1 and kw2:
                    for sep in COMMON_SEPARATORS[:5]:
                        candidates.add(f"{kw1}{sep}{kw2}")
                        candidates.add(f"{kw1.capitalize()}{sep}{kw2.capitalize()}")

        # Write output
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        sorted_candidates = sorted(candidates)
        with open(output, "w", encoding="utf-8") as fh:
            for candidate in sorted_candidates:
                if candidate:  # skip empty strings
                    fh.write(candidate + "\n")

        # Register the generated wordlist
        name = Path(output_path).stem
        self.registry[name] = {
            "name": name,
            "path": output_path,
            "source": "generated",
            "keywords": keywords,
            "generated": datetime.now(UTC).isoformat(),
            "discovered": False,
        }
        self._save_registry()

        return output_path

    def combine_wordlists(
        self,
        names: list[str],
        output_path: str,
        deduplicate: bool = True,
    ) -> dict[str, Any]:
        """Combine multiple wordlists into a single file.

        Args:
            names:       List of wordlist names to combine.
            output_path: Destination file path.
            deduplicate: If ``True``, remove duplicate lines.

        Returns:
            A dictionary with ``total_lines``, ``unique_lines``,
            ``source_count``, and ``output_path`` keys.
        """
        total_lines = 0
        seen: set[str] = set() if deduplicate else set()  # type: ignore
        lines_written = 0

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        with open(output, "w", encoding="utf-8") as out_fh:
            for name in names:
                entry = self.registry.get(name)
                if not entry:
                    continue

                path = Path(entry["path"])
                if not path.exists():
                    continue

                try:
                    with open(
                        path, encoding="utf-8", errors="replace"
                    ) as in_fh:
                        for line in in_fh:
                            total_lines += 1
                            stripped = line.rstrip("\n\r")
                            if deduplicate:
                                if stripped in seen:
                                    continue
                                seen.add(stripped)
                            out_fh.write(stripped + "\n")
                            lines_written += 1
                except OSError:
                    continue

        return {
            "total_lines": total_lines,
            "unique_lines": lines_written,
            "duplicates_removed": total_lines - lines_written,
            "source_count": len(names),
            "output_path": output_path,
        }

    # -- Private helpers -----------------------------------------------------

    @staticmethod
    def _generate_case_variants(word: str) -> list[str]:
        """Generate common case variants of a word.

        Args:
            word: The input word.

        Returns:
            A list of case variants.
        """
        variants: list[str] = [
            word.lower(),
            word.upper(),
            word.capitalize(),
            word.title(),
            word.swapcase(),
        ]

        # Toggle first letter case
        if word:
            variants.append(word[0].lower() + word[1:])
            variants.append(word[0].upper() + word[1:])

        # Remove duplicates while preserving order
        seen: set[str] = set()
        unique: list[str] = []
        for v in variants:
            if v not in seen:
                seen.add(v)
                unique.append(v)
        return unique

    @staticmethod
    def _leet_speak(word: str) -> str:
        """Apply basic leet-speak substitutions to a word.

        Args:
            word: The input word.

        Returns:
            The leet-speak version.
        """
        return "".join(LEET_MAP.get(c, c) for c in word)

    @staticmethod
    def _human_size(size_bytes: int) -> str:
        """Convert a byte count into a human-readable string."""
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(size_bytes) < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0  # type: ignore[assignment]
        return f"{size_bytes:.1f} PB"


# ---------------------------------------------------------------------------
# Module wrapper
# ---------------------------------------------------------------------------


class WordlistManagerModule(BaseModule):
    """Module wrapper for the :class:`WordlistManager` utility.

    Exposes wordlist management operations (list, add, remove, generate,
    stats, combine) through the standard Winxploit module interface.

    This allows operators to manage their wordlist collection from the
    framework console using the familiar ``use`` / ``set`` / ``run``
    workflow.

    **Actions**:

    * ``list``     -- List all discovered and registered wordlists.
    * ``add``      -- Register a new wordlist by path.
    * ``remove``   -- Remove a wordlist from the registry.
    * ``generate`` -- Generate a targeted wordlist from keywords.
    * ``stats``    -- Show detailed statistics for a wordlist.
    * ``combine``  -- Merge multiple wordlists into one file.
    """

    # -- Module metadata ----------------------------------------------------

    name = "auxiliary/crack/wordlist_manager"
    description = (
        "Manage wordlists and rules for offline cracking -- discover, "
        "register, generate targeted lists, and combine wordlists"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://github.com/danielmiessler/SecLists",
    ]
    mitre_attack: list[str] = []
    target_os = ["Linux"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.STEALTH
    opsec_artifacts: list[str] = []
    reliability = Reliability.STABLE
    cleanup_supported = False

    def __init__(self) -> None:
        """Initialise the module and create the WordlistManager instance."""
        super().__init__()
        self._manager: WordlistManager | None = None

    def _get_manager(self) -> WordlistManager:
        """Lazily initialise and return the WordlistManager.

        Returns:
            The :class:`WordlistManager` instance.
        """
        if self._manager is None:
            wordlist_dir = self.get_option("WORDLIST_DIR")
            self._manager = WordlistManager(
                wordlist_dir=wordlist_dir or None,
            )
        return self._manager

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        """Register all configurable options for the wordlist manager."""
        self.register_option(
            name="ACTION",
            description="Action to perform",
            option_type=OptionType.ENUM,
            required=True,
            default="list",
            choices=["list", "add", "remove", "generate", "stats", "combine"],
        )
        self.register_option(
            name="WORDLIST_PATH",
            description="Path to a wordlist file (for add action)",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="WORDLIST_NAME",
            description="Friendly name for the wordlist",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="KEYWORDS",
            description="Comma-separated keywords for targeted generation",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Output path for generate/combine actions",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="WORDLIST_NAMES",
            description="Comma-separated wordlist names for combine action",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="COPY_FILE",
            description="Copy the wordlist file into the managed directory (for add)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="DELETE_FILE",
            description="Delete the wordlist file from disk (for remove)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="WORDLIST_DIR",
            description="Custom directory for managed wordlists",
            option_type=OptionType.PATH,
            required=False,
            default=WINXPLOIT_WORDLIST_DIR,
        )
        self.register_option(
            name="DEDUPLICATE",
            description="Remove duplicate lines when combining wordlists",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # -- Check --------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Report information about available wordlists and rules.

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`CheckResult` with wordlist availability information.
        """
        manager = self._get_manager()
        wordlists = manager.list_wordlists()
        rules = manager.discover_rules()

        details_parts: list[str] = []
        details_parts.append(f"Registered wordlists: {len(wordlists)}")

        available = [w for w in wordlists if w["exists"]]
        missing = [w for w in wordlists if not w["exists"]]
        details_parts.append(f"  Available: {len(available)}")
        details_parts.append(f"  Missing:   {len(missing)}")

        if available:
            details_parts.append("\nAvailable wordlists:")
            for w in available[:20]:
                details_parts.append(f"  {w['name']:30s} {w['path']}")
            if len(available) > 20:
                details_parts.append(f"  ... and {len(available) - 20} more")

        details_parts.append(f"\nDiscovered rule files: {len(rules)}")
        if rules:
            for name, path in sorted(rules.items())[:15]:
                details_parts.append(f"  {name:30s} {path}")
            if len(rules) > 15:
                details_parts.append(f"  ... and {len(rules) - 15} more")

        details_parts.append(
            f"\nManaged directory: {manager.wordlist_dir}"
        )

        return CheckResult(
            vulnerable=True,
            confidence=1.0,
            details="\n".join(details_parts),
        )

    # -- Run ----------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute the requested wordlist management action.

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`ModuleResult` with action-specific output.
        """
        action = self.get_option("ACTION") or "list"
        manager = self._get_manager()

        dispatch: dict[str, Any] = {
            "list": self._action_list,
            "add": self._action_add,
            "remove": self._action_remove,
            "generate": self._action_generate,
            "stats": self._action_stats,
            "combine": self._action_combine,
        }

        handler = dispatch.get(action)
        if handler is None:
            return ModuleResult.failure(
                error=f"Unknown action: {action}",
                output=f"Valid actions: {', '.join(dispatch.keys())}",
            )

        return await handler(manager)

    # -- Action handlers -----------------------------------------------------

    async def _action_list(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """List all registered wordlists.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` with the wordlist listing.
        """
        start_time = datetime.now(UTC)
        wordlists = manager.list_wordlists()

        output_lines: list[str] = []
        output_lines.append(f"[*] Registered wordlists ({len(wordlists)}):")
        output_lines.append("")
        output_lines.append(
            f"  {'Name':<30} {'Source':<12} {'Status':<10} Path"
        )
        output_lines.append(
            f"  {'----':<30} {'------':<12} {'------':<10} ----"
        )

        for w in wordlists:
            status = "OK" if w["exists"] else "MISSING"
            output_lines.append(
                f"  {w['name']:<30} {w['source']:<12} {status:<10} {w['path']}"
            )

        # Also list rules
        rules = manager.discover_rules()
        if rules:
            output_lines.append("")
            output_lines.append(f"[*] Available rule files ({len(rules)}):")
            output_lines.append("")
            for name, path in sorted(rules.items()):
                output_lines.append(f"  {name:<30} {path}")

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data={
                "wordlists": wordlists,
                "rules": rules,
            },
            start_time=start_time,
            end_time=datetime.now(UTC),
        )

    async def _action_add(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """Add a wordlist to the registry.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` confirming the addition.
        """
        start_time = datetime.now(UTC)
        path = self.get_option("WORDLIST_PATH")
        name = self.get_option("WORDLIST_NAME")
        copy = self.get_option("COPY_FILE")

        if not path:
            return ModuleResult.failure(
                error="WORDLIST_PATH is required for the 'add' action.",
            )

        # Sanitize file path to prevent injection
        try:
            sanitize_command_arg(path)
        except ValueError as exc:
            return ModuleResult.failure(
                error=f"Invalid WORDLIST_PATH value: {exc}",
            )

        if not name:
            name = Path(path).stem

        try:
            entry = manager.add_wordlist(name, path, copy=copy or False)
        except FileNotFoundError as exc:
            return ModuleResult.failure(error=str(exc))

        output = (
            f"[+] Wordlist '{name}' registered successfully.\n"
            f"    Path: {entry['path']}\n"
            f"    Source: {entry['source']}"
        )

        return ModuleResult.ok(
            output=output,
            structured_data=entry,
            start_time=start_time,
            end_time=datetime.now(UTC),
        )

    async def _action_remove(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """Remove a wordlist from the registry.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` confirming the removal.
        """
        start_time = datetime.now(UTC)
        name = self.get_option("WORDLIST_NAME")
        delete_file = self.get_option("DELETE_FILE")

        if not name:
            return ModuleResult.failure(
                error="WORDLIST_NAME is required for the 'remove' action.",
            )

        success = manager.remove_wordlist(name, delete_file=delete_file or False)

        if success:
            output = f"[+] Wordlist '{name}' removed from registry."
            if delete_file:
                output += "\n    File also deleted from disk."
        else:
            output = f"[-] Wordlist '{name}' not found in registry."

        return ModuleResult.ok(
            output=output,
            structured_data={"name": name, "removed": success},
            start_time=start_time,
            end_time=datetime.now(UTC),
        )

    async def _action_generate(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """Generate a targeted wordlist from keywords.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` with the generated wordlist path.
        """
        start_time = datetime.now(UTC)
        keywords_raw = self.get_option("KEYWORDS")
        output_file = self.get_option("OUTPUT_FILE")

        if not keywords_raw:
            return ModuleResult.failure(
                error="KEYWORDS is required for the 'generate' action. "
                "Provide comma-separated keywords.",
            )

        # Sanitize keywords input
        try:
            sanitize_command_arg(keywords_raw)
        except ValueError as exc:
            return ModuleResult.failure(
                error=f"Invalid KEYWORDS value: {exc}",
            )

        keywords = [k.strip() for k in keywords_raw.split(",") if k.strip()]
        if not keywords:
            return ModuleResult.failure(
                error="No valid keywords provided.",
            )

        output_path = manager.generate_targeted(
            keywords=keywords,
            output_path=output_file,
        )

        # Get stats on generated file
        stats = manager.get_stats(Path(output_path).stem)
        line_count = stats["line_count"] if stats else 0
        size_human = stats["size_human"] if stats else "unknown"

        output_lines: list[str] = [
            f"[+] Generated targeted wordlist from {len(keywords)} keywords",
            f"    Keywords: {', '.join(keywords)}",
            f"    Output: {output_path}",
            f"    Candidates: {line_count}",
            f"    Size: {size_human}",
        ]

        artifacts = [Artifact(
            artifact_type=ArtifactType.FILE,
            path=output_path,
            action=ArtifactAction.CREATED,
            description="Generated targeted wordlist",
        )]

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data={
                "keywords": keywords,
                "output_path": output_path,
                "line_count": line_count,
            },
            artifacts_created=artifacts,
            start_time=start_time,
            end_time=datetime.now(UTC),
        )

    async def _action_stats(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """Show statistics for a wordlist.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` with wordlist statistics.
        """
        start_time = datetime.now(UTC)
        name = self.get_option("WORDLIST_NAME")

        if not name:
            # Show stats for all wordlists
            all_stats: list[dict[str, Any]] = []
            output_lines: list[str] = [
                "[*] Wordlist statistics:",
                "",
                f"  {'Name':<30} {'Lines':<12} {'Size':<12} Path",
                f"  {'----':<30} {'-----':<12} {'----':<12} ----",
            ]

            for wl in manager.list_wordlists():
                if wl["exists"]:
                    stats = manager.get_stats(wl["name"])
                    if stats:
                        all_stats.append(stats)
                        output_lines.append(
                            f"  {stats['name']:<30} "
                            f"{stats['line_count']:<12} "
                            f"{stats['size_human']:<12} "
                            f"{stats['path']}"
                        )

            return ModuleResult.ok(
                output="\n".join(output_lines),
                structured_data={"wordlist_stats": all_stats},
                start_time=start_time,
                end_time=datetime.now(UTC),
            )

        stats = manager.get_stats(name)
        if not stats:
            return ModuleResult.failure(
                error=f"Wordlist '{name}' not found or file does not exist.",
            )

        output_lines = [
            f"[*] Statistics for wordlist '{name}':",
            f"    Path:       {stats['path']}",
            f"    Line count: {stats['line_count']}",
            f"    File size:  {stats['size_human']} ({stats['size_bytes']} bytes)",
        ]

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=stats,
            start_time=start_time,
            end_time=datetime.now(UTC),
        )

    async def _action_combine(
        self,
        manager: WordlistManager,
    ) -> ModuleResult:
        """Combine multiple wordlists into one.

        Args:
            manager: The WordlistManager instance.

        Returns:
            A :class:`ModuleResult` with combination statistics.
        """
        start_time = datetime.now(UTC)
        names_raw = self.get_option("WORDLIST_NAMES")
        output_file = self.get_option("OUTPUT_FILE")
        deduplicate = self.get_option("DEDUPLICATE")

        if not names_raw:
            return ModuleResult.failure(
                error="WORDLIST_NAMES is required for the 'combine' action. "
                "Provide comma-separated wordlist names.",
            )
        if not output_file:
            return ModuleResult.failure(
                error="OUTPUT_FILE is required for the 'combine' action.",
            )

        names = [n.strip() for n in names_raw.split(",") if n.strip()]
        if not names:
            return ModuleResult.failure(error="No valid wordlist names provided.")

        result = manager.combine_wordlists(
            names=names,
            output_path=output_file,
            deduplicate=deduplicate or True,
        )

        output_lines: list[str] = [
            f"[+] Combined {result['source_count']} wordlists",
            f"    Output:       {result['output_path']}",
            f"    Total lines:  {result['total_lines']}",
            f"    Unique lines: {result['unique_lines']}",
            f"    Duplicates:   {result['duplicates_removed']}",
        ]

        artifacts = [Artifact(
            artifact_type=ArtifactType.FILE,
            path=output_file,
            action=ArtifactAction.CREATED,
            description="Combined wordlist",
        )]

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=result,
            artifacts_created=artifacts,
            start_time=start_time,
            end_time=datetime.now(UTC),
        )
