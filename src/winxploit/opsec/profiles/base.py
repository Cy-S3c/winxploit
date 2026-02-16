"""
winxploit.opsec.profiles.base - OPSEC Profile Definitions
==========================================================

Defines the :class:`OPSECProfile` dataclass and the :class:`ProfileManager`
which provides predefined profiles and profile persistence.

An OPSEC profile is a policy object that controls how the OPSEC engine
evaluates and gates module execution.  It specifies:

* Maximum OPSEC rating allowed.
* Pre-flight and cleanup requirements.
* Risk-score thresholds for auto-approve and blocking.
* Technique and module allow/block lists.

Predefined profiles:

* **GHOST** -- Minimal footprint.  Only stealth/low modules allowed.
  Aggressive credential techniques blocked.  Every operation logged.
* **PROFESSIONAL** -- Standard red-team engagement.  Most techniques
  permitted up to HIGH rating.  Pre-flight checks enforced.
* **AGGRESSIVE** -- Assumed-breach or purple-team.  Nearly everything
  allowed.  Only the most dangerous operations require confirmation.
* **CTF** -- Capture-the-flag / lab.  Nothing blocked.  No confirmations.

Usage::

    from winxploit.opsec.profiles.base import ProfileManager

    manager = ProfileManager()
    profile = manager.get_profile("PROFESSIONAL")

    # Create a custom variant
    custom = manager.create_custom("my_stealth", base="GHOST", max_artifacts=2)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import copy
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from winxploit.core.module_base import OpsecRating

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OPSECProfile dataclass
# ---------------------------------------------------------------------------


@dataclass
class OPSECProfile:
    """Policy object controlling OPSEC engine behaviour.

    Attributes
    ----------
    name:
        Short identifier for the profile (e.g. ``"GHOST"``).
    description:
        Human-readable description of the profile's purpose.
    max_opsec_level:
        Maximum module OPSEC rating allowed by this profile.
        Modules with a higher rating are blocked.
    require_preflight:
        Whether pre-flight checks are mandatory before execution.
    require_cleanup:
        Whether modules must support cleanup to be allowed.
    auto_approve_threshold:
        Risk scores strictly below this value are auto-approved.
        Range: 0--100.
    block_threshold:
        Risk scores at or above this value are blocked.  Range: 0--100.
    blocked_techniques:
        List of MITRE ATT&CK technique IDs that are forbidden.
    allowed_techniques:
        Whitelist of MITRE technique IDs.  When non-empty, **only**
        these techniques are permitted (everything else is blocked).
    blocked_modules:
        List of module names (paths) that are forbidden.
    max_artifacts:
        Maximum number of artifacts a module may create before a
        warning is issued.  0 means no limit.
    log_all_operations:
        Whether every module execution should be logged to the
        engagement log regardless of OPSEC outcome.
    require_confirmation_for_loud:
        Whether modules with HIGH or LOUD ratings require explicit
        operator confirmation even if the risk score is below the
        auto-approve threshold.
    """

    name: str = "default"
    description: str = "Default OPSEC profile"
    max_opsec_level: str = OpsecRating.LOUD
    require_preflight: bool = True
    require_cleanup: bool = False
    auto_approve_threshold: int = 50
    block_threshold: int = 90
    blocked_techniques: list[str] = field(default_factory=list)
    allowed_techniques: list[str] = field(default_factory=list)
    blocked_modules: list[str] = field(default_factory=list)
    max_artifacts: int = 0
    log_all_operations: bool = False
    require_confirmation_for_loud: bool = True

    def __post_init__(self) -> None:
        """Validate profile constraints after initialisation."""
        if self.auto_approve_threshold < 0 or self.auto_approve_threshold > 100:
            raise ValueError(
                f"auto_approve_threshold must be 0-100, "
                f"got {self.auto_approve_threshold}"
            )
        if self.block_threshold < 0 or self.block_threshold > 100:
            raise ValueError(
                f"block_threshold must be 0-100, got {self.block_threshold}"
            )
        if (
            self.block_threshold <= self.auto_approve_threshold
            and self.block_threshold < 100
        ):
            raise ValueError(
                f"block_threshold ({self.block_threshold}) must be greater "
                f"than auto_approve_threshold ({self.auto_approve_threshold})"
            )

    def __str__(self) -> str:
        return (
            f"OPSECProfile('{self.name}', max_opsec={self.max_opsec_level}, "
            f"preflight={'yes' if self.require_preflight else 'no'}, "
            f"cleanup={'yes' if self.require_cleanup else 'no'}, "
            f"auto_approve={self.auto_approve_threshold}, "
            f"block={self.block_threshold})"
        )

    def info(self) -> str:
        """Return a multi-line, human-readable summary of the profile."""
        sep = "-" * 60
        lines: list[str] = [
            sep,
            f"  OPSEC Profile: {self.name}",
            sep,
            f"  Description:         {self.description}",
            f"  Max OPSEC Level:     {self.max_opsec_level}",
            f"  Require Preflight:   {'yes' if self.require_preflight else 'no'}",
            f"  Require Cleanup:     {'yes' if self.require_cleanup else 'no'}",
            f"  Auto-Approve Below:  {self.auto_approve_threshold}",
            f"  Block At/Above:      {self.block_threshold}",
            f"  Max Artifacts:       {self.max_artifacts or 'unlimited'}",
            f"  Log All Operations:  {'yes' if self.log_all_operations else 'no'}",
            f"  Confirm for Loud:    {'yes' if self.require_confirmation_for_loud else 'no'}",
        ]
        if self.blocked_techniques:
            lines.append(
                f"  Blocked Techniques:  {', '.join(self.blocked_techniques)}"
            )
        else:
            lines.append("  Blocked Techniques:  (none)")
        if self.allowed_techniques:
            lines.append(
                f"  Allowed Techniques:  {', '.join(self.allowed_techniques)}"
            )
        else:
            lines.append("  Allowed Techniques:  (all)")
        if self.blocked_modules:
            lines.append(
                f"  Blocked Modules:     {', '.join(self.blocked_modules)}"
            )
        else:
            lines.append("  Blocked Modules:     (none)")
        lines.append(sep)
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Predefined profiles
# ---------------------------------------------------------------------------


GHOST = OPSECProfile(
    name="GHOST",
    description=(
        "Maximum stealth. Only stealth and low-noise modules permitted. "
        "Credential dumping and PowerShell execution are blocked. "
        "Cleanup is mandatory. All operations are logged."
    ),
    max_opsec_level=OpsecRating.LOW,
    require_preflight=True,
    require_cleanup=True,
    auto_approve_threshold=20,
    block_threshold=60,
    blocked_techniques=[
        "T1003.001",   # LSASS Memory
        "T1003.002",   # SAM
        "T1003.003",   # NTDS
        "T1003.004",   # LSA Secrets
        "T1003.006",   # DCSync
        "T1059.001",   # PowerShell
        "T1059.003",   # Windows Command Shell (direct)
        "T1055",       # Process Injection
        "T1055.001",   # DLL Injection
        "T1055.012",   # Process Hollowing
        "T1562.001",   # Disable or Modify Tools
        "T1070.001",   # Clear Event Logs
        "T1569.002",   # Service Execution
    ],
    allowed_techniques=[],
    blocked_modules=[],
    max_artifacts=2,
    log_all_operations=True,
    require_confirmation_for_loud=True,
)


PROFESSIONAL = OPSECProfile(
    name="PROFESSIONAL",
    description=(
        "Standard professional red-team engagement profile. Most "
        "techniques are permitted up to HIGH OPSEC rating. Pre-flight "
        "checks are enforced and cleanup is required. All operations "
        "are logged for the engagement report."
    ),
    max_opsec_level=OpsecRating.HIGH,
    require_preflight=True,
    require_cleanup=True,
    auto_approve_threshold=50,
    block_threshold=90,
    blocked_techniques=[],
    allowed_techniques=[],
    blocked_modules=[],
    max_artifacts=5,
    log_all_operations=True,
    require_confirmation_for_loud=True,
)


AGGRESSIVE = OPSECProfile(
    name="AGGRESSIVE",
    description=(
        "Assumed-breach or purple-team profile. Nearly all techniques "
        "and modules are permitted, including LOUD operations. Only "
        "the most extreme risk scores trigger a block. Pre-flight "
        "checks and cleanup are optional."
    ),
    max_opsec_level=OpsecRating.LOUD,
    require_preflight=False,
    require_cleanup=False,
    auto_approve_threshold=80,
    block_threshold=99,
    blocked_techniques=[],
    allowed_techniques=[],
    blocked_modules=[],
    max_artifacts=0,
    log_all_operations=False,
    require_confirmation_for_loud=False,
)


CTF = OPSECProfile(
    name="CTF",
    description=(
        "Capture-the-flag and lab profile. Nothing is blocked. No "
        "confirmations required. Pre-flight and cleanup are disabled. "
        "Designed for controlled environments where stealth is "
        "irrelevant."
    ),
    max_opsec_level=OpsecRating.LOUD,
    require_preflight=False,
    require_cleanup=False,
    auto_approve_threshold=100,
    block_threshold=100,
    blocked_techniques=[],
    allowed_techniques=[],
    blocked_modules=[],
    max_artifacts=0,
    log_all_operations=False,
    require_confirmation_for_loud=False,
)


# Registry of all built-in profiles keyed by uppercase name.
PROFILES: dict[str, OPSECProfile] = {
    "GHOST": GHOST,
    "PROFESSIONAL": PROFESSIONAL,
    "AGGRESSIVE": AGGRESSIVE,
    "CTF": CTF,
}


# ---------------------------------------------------------------------------
# ProfileManager
# ---------------------------------------------------------------------------


class ProfileManager:
    """Manages OPSEC profiles -- listing, creation, persistence.

    The manager starts with the four predefined profiles and allows
    operators to create custom profiles, save them to YAML, and load
    them back.

    Usage::

        manager = ProfileManager()
        profile = manager.get_profile("PROFESSIONAL")
        custom = manager.create_custom("stealthy", base="GHOST", max_artifacts=1)
        manager.save_profile(custom, "/tmp/stealthy.yaml")
    """

    def __init__(self) -> None:
        # Deep-copy built-ins so mutations don't affect the module-level
        # constants.
        self._profiles: dict[str, OPSECProfile] = {
            name: copy.deepcopy(profile)
            for name, profile in PROFILES.items()
        }

    # ------------------------------------------------------------------
    # Retrieval
    # ------------------------------------------------------------------

    def get_profile(self, name: str) -> OPSECProfile:
        """Get a profile by name (case-insensitive).

        Parameters
        ----------
        name:
            Profile name to look up.

        Returns
        -------
        OPSECProfile
            A deep copy of the requested profile.

        Raises
        ------
        KeyError
            If no profile with the given name exists.
        """
        key = name.upper()
        if key not in self._profiles:
            available = ", ".join(sorted(self._profiles.keys()))
            raise KeyError(
                f"Unknown OPSEC profile '{name}'. Available: {available}"
            )
        return copy.deepcopy(self._profiles[key])

    def list_profiles(self) -> list[OPSECProfile]:
        """List all available profiles.

        Returns
        -------
        list[OPSECProfile]
            Deep copies of every registered profile.
        """
        return [copy.deepcopy(p) for p in self._profiles.values()]

    def list_profile_names(self) -> list[str]:
        """Return names of all registered profiles.

        Returns
        -------
        list[str]
            Sorted list of profile names.
        """
        return sorted(self._profiles.keys())

    # ------------------------------------------------------------------
    # Creation
    # ------------------------------------------------------------------

    def create_custom(
        self,
        name: str,
        base: str = "PROFESSIONAL",
        **overrides: Any,
    ) -> OPSECProfile:
        """Create a custom profile by cloning a base and applying overrides.

        The new profile is automatically registered with the manager.

        Parameters
        ----------
        name:
            Name for the new custom profile.
        base:
            Name of the base profile to clone from.
        **overrides:
            Field names from :class:`OPSECProfile` to override.

        Returns
        -------
        OPSECProfile
            The newly created profile.

        Raises
        ------
        KeyError
            If the base profile does not exist.
        ValueError
            If any override key is not a valid OPSECProfile field.
        """
        base_profile = self.get_profile(base)
        valid_fields = {f.name for f in base_profile.__dataclass_fields__.values()}

        for key in overrides:
            if key not in valid_fields:
                raise ValueError(
                    f"Invalid profile field '{key}'. Valid fields: "
                    f"{', '.join(sorted(valid_fields))}"
                )

        # Apply overrides.
        profile_dict = asdict(base_profile)
        profile_dict.update(overrides)
        profile_dict["name"] = name

        custom = OPSECProfile(**profile_dict)
        self._profiles[name.upper()] = custom

        logger.info(
            "Created custom OPSEC profile '%s' based on '%s' with overrides: %s",
            name,
            base,
            list(overrides.keys()),
        )

        return custom

    def register_profile(self, profile: OPSECProfile) -> None:
        """Register an externally-created profile with the manager.

        Parameters
        ----------
        profile:
            The profile to register.
        """
        self._profiles[profile.name.upper()] = copy.deepcopy(profile)
        logger.info("Registered OPSEC profile '%s'", profile.name)

    def remove_profile(self, name: str) -> bool:
        """Remove a profile by name.

        Built-in profiles (GHOST, PROFESSIONAL, AGGRESSIVE, CTF) cannot
        be removed.

        Parameters
        ----------
        name:
            Profile name to remove.

        Returns
        -------
        bool
            ``True`` if the profile was removed, ``False`` if it was a
            built-in or did not exist.
        """
        key = name.upper()
        if key in PROFILES:
            logger.warning(
                "Cannot remove built-in profile '%s'", name
            )
            return False
        if key in self._profiles:
            del self._profiles[key]
            logger.info("Removed OPSEC profile '%s'", name)
            return True
        return False

    # ------------------------------------------------------------------
    # Persistence (YAML)
    # ------------------------------------------------------------------

    def save_profile(self, profile: OPSECProfile, path: str | Path) -> None:
        """Persist a profile to a YAML file.

        Parameters
        ----------
        profile:
            The profile to save.
        path:
            Filesystem path for the YAML file.
        """
        try:
            import yaml
        except ImportError:
            # Fallback: write as a simple key=value format if PyYAML is
            # not installed.
            logger.warning(
                "PyYAML not available. Saving profile in fallback format."
            )
            self._save_profile_fallback(profile, path)
            return

        data = asdict(profile)
        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)

        with open(file_path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(
                data,
                fh,
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            )

        logger.info("Saved OPSEC profile '%s' to %s", profile.name, file_path)

    def load_profile(self, path: str | Path) -> OPSECProfile:
        """Load a profile from a YAML file.

        The loaded profile is automatically registered with the manager.

        Parameters
        ----------
        path:
            Filesystem path to the YAML profile file.

        Returns
        -------
        OPSECProfile
            The loaded profile.

        Raises
        ------
        FileNotFoundError
            If the file does not exist.
        ValueError
            If the file contents are invalid.
        """
        try:
            import yaml
        except ImportError:
            return self._load_profile_fallback(path)

        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Profile file not found: {file_path}")

        with open(file_path, encoding="utf-8") as fh:
            data: dict[str, Any] = yaml.safe_load(fh)

        if not isinstance(data, dict):
            raise ValueError(
                f"Invalid profile file format: expected a YAML mapping, "
                f"got {type(data).__name__}"
            )

        # Filter to valid fields only.
        valid_fields = {f.name for f in OPSECProfile.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in valid_fields}

        try:
            profile = OPSECProfile(**filtered)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid profile data: {exc}") from exc

        self._profiles[profile.name.upper()] = profile
        logger.info(
            "Loaded OPSEC profile '%s' from %s", profile.name, file_path
        )

        return profile

    # ------------------------------------------------------------------
    # Fallback persistence (no PyYAML dependency)
    # ------------------------------------------------------------------

    @staticmethod
    def _save_profile_fallback(profile: OPSECProfile, path: str | Path) -> None:
        """Save a profile in a simple INI-like format when PyYAML is absent.

        Parameters
        ----------
        profile:
            The profile to save.
        path:
            Filesystem path for the output file.
        """
        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)

        data = asdict(profile)
        lines: list[str] = [f"# Winxploit OPSEC Profile: {profile.name}", ""]

        for key, value in data.items():
            if isinstance(value, list):
                lines.append(f"{key} = {','.join(str(v) for v in value)}")
            elif isinstance(value, bool):
                lines.append(f"{key} = {'true' if value else 'false'}")
            else:
                lines.append(f"{key} = {value}")

        with open(file_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

        logger.info(
            "Saved OPSEC profile '%s' (fallback format) to %s",
            profile.name,
            file_path,
        )

    def _load_profile_fallback(self, path: str | Path) -> OPSECProfile:
        """Load a profile from the fallback INI-like format.

        Parameters
        ----------
        path:
            Filesystem path to the profile file.

        Returns
        -------
        OPSECProfile
            The loaded profile.
        """
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Profile file not found: {file_path}")

        data: dict[str, Any] = {}
        valid_fields = {f.name for f in OPSECProfile.__dataclass_fields__.values()}
        field_types: dict[str, type] = {}
        for f in OPSECProfile.__dataclass_fields__.values():
            field_types[f.name] = f.type

        with open(file_path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()

                if key not in valid_fields:
                    continue

                # Attempt type coercion based on known fields.
                if key in (
                    "require_preflight",
                    "require_cleanup",
                    "log_all_operations",
                    "require_confirmation_for_loud",
                ):
                    data[key] = value.lower() in ("true", "1", "yes")
                elif key in (
                    "auto_approve_threshold",
                    "block_threshold",
                    "max_artifacts",
                ):
                    try:
                        data[key] = int(value)
                    except ValueError:
                        data[key] = 0
                elif key in (
                    "blocked_techniques",
                    "allowed_techniques",
                    "blocked_modules",
                ):
                    data[key] = [
                        v.strip() for v in value.split(",") if v.strip()
                    ]
                else:
                    data[key] = value

        try:
            profile = OPSECProfile(**data)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid profile data: {exc}") from exc

        self._profiles[profile.name.upper()] = profile
        logger.info(
            "Loaded OPSEC profile '%s' (fallback format) from %s",
            profile.name,
            file_path,
        )

        return profile

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        names = ", ".join(sorted(self._profiles.keys()))
        return f"<ProfileManager profiles=[{names}]>"
