"""
winxploit.core.module_base - Base Module Class
===============================================

Defines :class:`BaseModule`, the abstract base that **every** Winxploit
module must inherit from, together with the :class:`ModuleOption` descriptor
used for the Metasploit-style ``set`` / ``get`` options interface.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from winxploit.core.exceptions import ModuleValidationError
from winxploit.core.module_result import CheckResult, ModuleResult

# ---------------------------------------------------------------------------
# Enums for constrained metadata fields
# ---------------------------------------------------------------------------


class OpsecRating(StrEnum):
    """How noisy a module is on the target."""

    STEALTH = "stealth"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    LOUD = "loud"


class Reliability(StrEnum):
    """Maturity / trustworthiness of a module."""

    STABLE = "stable"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"


class RequiredAccess(StrEnum):
    """Kind of access needed before the module can execute."""

    LOCAL_SHELL = "local_shell"
    REMOTE_SMB = "remote_smb"
    REMOTE_WINRM = "remote_winrm"
    REMOTE_WMI = "remote_wmi"
    REMOTE_DCOM = "remote_dcom"
    REMOTE_MSSQL = "remote_mssql"
    REMOTE_SSH = "remote_ssh"
    REMOTE_RDP = "remote_rdp"
    AGENT = "agent"
    NONE = "none"


class OptionType(StrEnum):
    """Supported data-types for module options."""

    STRING = "string"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"
    PORT = "port"
    ADDRESS = "address"
    PATH = "path"
    ENUM = "enum"


# ---------------------------------------------------------------------------
# ModuleOption
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ModuleOption:
    """Describes a single configurable option for a module.

    Attributes:
        name:         Machine name (e.g. ``"RHOST"``).
        description:  Human-readable help text.
        option_type:  Data type for validation.
        required:     Whether the option must be set before execution.
        default:      Default value (``None`` means *no default*).
        current:      Currently-set value; starts at *default*.
        choices:      Valid values when ``option_type`` is ``ENUM``.
    """

    name: str
    description: str
    option_type: OptionType = OptionType.STRING
    required: bool = True
    default: Any = None
    current: Any = None
    choices: list[str] | None = None

    def __post_init__(self) -> None:
        if self.current is None and self.default is not None:
            self.current = self.default

    # -- Validation ----------------------------------------------------------

    def validate(self) -> str | None:
        """Return an error string if the current value is invalid, else ``None``."""
        if self.required and self.current is None:
            return f"Required option '{self.name}' is not set"

        if self.current is None:
            return None

        match self.option_type:
            case OptionType.INTEGER:
                if not isinstance(self.current, int):
                    try:
                        int(self.current)
                    except (ValueError, TypeError):
                        return f"Option '{self.name}' must be an integer"

            case OptionType.FLOAT:
                if not isinstance(self.current, float):
                    try:
                        float(self.current)
                    except (ValueError, TypeError):
                        return f"Option '{self.name}' must be a float"

            case OptionType.BOOLEAN:
                if not isinstance(self.current, bool) and str(self.current).lower() not in (
                    "true",
                    "false",
                    "yes",
                    "no",
                    "1",
                    "0",
                ):
                    return f"Option '{self.name}' must be a boolean"

            case OptionType.PORT:
                try:
                    port = int(self.current)
                except (ValueError, TypeError):
                    return f"Option '{self.name}' must be a valid port number"
                if not 1 <= port <= 65535:
                    return f"Option '{self.name}' must be between 1 and 65535"

            case OptionType.ENUM:
                if self.choices and str(self.current) not in self.choices:
                    allowed = ", ".join(self.choices)
                    return (
                        f"Option '{self.name}' must be one of: {allowed}"
                    )

        return None

    def coerce(self) -> Any:
        """Return the current value coerced to the declared type."""
        if self.current is None:
            return None
        match self.option_type:
            case OptionType.INTEGER | OptionType.PORT:
                return int(self.current)
            case OptionType.FLOAT:
                return float(self.current)
            case OptionType.BOOLEAN:
                if isinstance(self.current, bool):
                    return self.current
                return str(self.current).lower() in ("true", "yes", "1")
            case _:
                return self.current


# ---------------------------------------------------------------------------
# Session protocol (structural typing for the session object)
# ---------------------------------------------------------------------------


@runtime_checkable
class SessionProtocol(Protocol):
    """Minimal interface that a session object must expose so modules can use it."""

    session_id: int | str
    host: str
    transport: str
    user_context: str
    integrity_level: str

    async def execute(self, command: str) -> str: ...
    async def upload(self, local_path: str, remote_path: str) -> bool: ...
    async def download(self, remote_path: str, local_path: str) -> bool: ...


# ---------------------------------------------------------------------------
# BaseModule
# ---------------------------------------------------------------------------


class BaseModule(abc.ABC):
    """Abstract base class that all Winxploit modules **must** inherit from.

    Subclasses are required to populate the class-level metadata attributes
    and implement the three lifecycle methods: :meth:`check`, :meth:`run`,
    and :meth:`cleanup`.

    Example::

        class GodPotato(BaseModule):
            name = "escalate/potato/godpotato"
            description = "GodPotato privilege escalation via SeImpersonatePrivilege"
            ...

            async def check(self, session):
                ...

            async def run(self, session):
                ...

            async def cleanup(self, session):
                ...
    """

    # -- Module metadata (override in subclasses) ----------------------------

    name: str = ""
    description: str = ""
    authors: list[str] = []
    references: list[str] = []
    mitre_attack: list[str] = []
    target_os: list[str] = []
    required_privileges: list[str] = []
    required_access: str = RequiredAccess.LOCAL_SHELL
    opsec_rating: str = OpsecRating.MEDIUM
    opsec_artifacts: list[str] = []
    reliability: str = Reliability.EXPERIMENTAL
    cleanup_supported: bool = False
    evasion_chain: list[str] = []

    def __init__(self) -> None:
        self.options: dict[str, ModuleOption] = {}
        self._register_options()

    # -- Option registration hook --------------------------------------------

    def _register_options(self) -> None:
        """Override to register module-specific options via :meth:`register_option`.

        Called automatically during ``__init__``.
        """

    def register_option(
        self,
        name: str,
        description: str,
        option_type: OptionType = OptionType.STRING,
        required: bool = True,
        default: Any = None,
        choices: list[str] | None = None,
    ) -> None:
        """Add a configurable option for this module.

        Args:
            name:         Machine name (conventionally UPPER_CASE).
            description:  Human-readable description.
            option_type:  Expected data type.
            required:     If ``True``, validation fails when unset.
            default:      Default value.
            choices:      Allowed values for ENUM options.
        """
        self.options[name] = ModuleOption(
            name=name,
            description=description,
            option_type=option_type,
            required=required,
            default=default,
            choices=choices,
        )

    # -- Option get / set ----------------------------------------------------

    def set_option(self, name: str, value: Any) -> None:
        """Set a module option by name.

        Args:
            name:  The option name (case-insensitive lookup).
            value: The value to assign.

        Raises:
            KeyError: If no option with that name exists.
        """
        key = self._resolve_option_name(name)
        self.options[key].current = value

    def get_option(self, name: str) -> Any:
        """Retrieve the coerced value of a module option.

        Args:
            name: The option name (case-insensitive lookup).

        Returns:
            The coerced value, or ``None`` if unset.

        Raises:
            KeyError: If no option with that name exists.
        """
        key = self._resolve_option_name(name)
        return self.options[key].coerce()

    def _resolve_option_name(self, name: str) -> str:
        """Resolve a case-insensitive option name to the canonical key.

        Raises:
            KeyError: If the name cannot be resolved.
        """
        if name in self.options:
            return name
        upper = name.upper()
        for key in self.options:
            if key.upper() == upper:
                return key
        raise KeyError(f"Unknown option: {name}")

    # -- Validation ----------------------------------------------------------

    def validate_options(self) -> list[str]:
        """Validate all options and return a list of error messages.

        Returns:
            A list of human-readable validation error strings.  Empty if
            everything is valid.
        """
        errors: list[str] = []
        for opt in self.options.values():
            err = opt.validate()
            if err is not None:
                errors.append(err)
        return errors

    def ensure_valid(self) -> None:
        """Validate options and raise if any are invalid.

        Raises:
            ModuleValidationError: With the collected error messages.
        """
        errors = self.validate_options()
        if errors:
            raise ModuleValidationError(
                f"Validation failed for module '{self.name}' with "
                f"{len(errors)} error(s)",
                errors=errors,
            )

    # -- Lifecycle methods ---------------------------------------------------

    @abc.abstractmethod
    async def check(self, session: SessionProtocol) -> CheckResult:
        """Probe the target to determine if the exploit is applicable.

        This method **must not** make any persistent changes on the target.

        Args:
            session: An active session to the target host.

        Returns:
            A :class:`CheckResult` indicating vulnerability status.
        """
        ...

    @abc.abstractmethod
    async def run(self, session: SessionProtocol) -> ModuleResult:
        """Execute the module's primary action.

        Args:
            session: An active session to the target host.

        Returns:
            A :class:`ModuleResult` with everything the module produced.
        """
        ...

    async def cleanup(self, session: SessionProtocol) -> bool:
        """Remove artifacts created by a prior :meth:`run` invocation.

        The default implementation returns ``False`` (cleanup not supported).
        Modules that set ``cleanup_supported = True`` **must** override this.

        Args:
            session: An active session to the target host.

        Returns:
            ``True`` if cleanup succeeded, ``False`` otherwise.
        """
        return False

    async def pre_flight_checks(self, session: SessionProtocol) -> list[str]:
        """Run pre-flight defense posture checks before module execution.

        Override in subclasses to add module-specific defense checks
        (e.g., checking for ASR rules that block LSASS dumping).

        The default implementation returns an empty list (no warnings).

        Args:
            session: An active session to the target host.

        Returns:
            A list of warning strings.  Empty means all clear.
            Non-empty warnings are informational; they do NOT block
            execution.  To block execution, raise an exception.
        """
        return []

    async def cleanup_verify(self, session: SessionProtocol) -> bool:
        """Verify that cleanup actually removed artifacts.

        Called automatically after :meth:`cleanup` to confirm that
        artifacts are truly gone.  Override in subclasses to implement
        specific verification logic (e.g., checking registry keys,
        verifying file deletion).

        Args:
            session: An active session to the target host.

        Returns:
            ``True`` if verification passed (artifacts are gone),
            ``False`` if residual artifacts were detected.
        """
        return True

    async def safe_run(self, session: SessionProtocol) -> ModuleResult:
        """Execute :meth:`run` with guaranteed cleanup on crash.

        This is the recommended entry point for the framework to invoke
        modules.  It wraps ``run()`` in a ``try / finally`` block that
        ensures ``cleanup()`` is always called when ``cleanup_supported``
        is ``True``, even if ``run()`` raises an unhandled exception.

        Sequence:
            1. Validate options (``ensure_valid()``).
            2. Call ``run(session)``.
            3. On success: return the result.
            4. On exception: attempt ``cleanup(session)``, then re-raise
               or return a failure result depending on the error type.

        This prevents the "dead session" problem where a module crashes
        mid-exploitation and leaves artifacts, open handles, or temporary
        files on the target with no cleanup.

        Args:
            session: An active session to the target host.

        Returns:
            The :class:`ModuleResult` from ``run()`` on success, or a
            failure result wrapping the exception on error.
        """
        import logging
        import traceback

        _logger = logging.getLogger(f"winxploit.module.{self.name}")

        self.ensure_valid()

        try:
            result = await self.run(session)
            return result
        except Exception as exc:
            _logger.error(
                "Module '%s' crashed during run(): %s",
                self.name,
                exc,
            )
            _logger.debug("Traceback:\n%s", traceback.format_exc())

            # Guaranteed cleanup attempt.
            if self.cleanup_supported:
                try:
                    _logger.info(
                        "Attempting cleanup for crashed module '%s'...",
                        self.name,
                    )
                    cleaned = await self.cleanup(session)
                    if cleaned:
                        _logger.info("Cleanup succeeded for '%s'.", self.name)
                    else:
                        _logger.warning(
                            "Cleanup returned False for '%s'.", self.name
                        )
                except Exception as cleanup_exc:
                    _logger.error(
                        "Cleanup also failed for '%s': %s",
                        self.name,
                        cleanup_exc,
                    )

            return ModuleResult.failure(
                f"Module crashed: {exc.__class__.__name__}: {exc}",
            )

    # -- Display helpers -----------------------------------------------------

    def info(self) -> str:
        """Return a multi-line, human-readable summary of the module."""
        sep = "-" * 60
        lines: list[str] = [
            sep,
            f"  Name:           {self.name}",
            f"  Description:    {self.description}",
            f"  Authors:        {', '.join(self.authors) if self.authors else 'N/A'}",
            f"  References:     {', '.join(self.references) if self.references else 'N/A'}",
            f"  MITRE ATT&CK:  {', '.join(self.mitre_attack) if self.mitre_attack else 'N/A'}",
            f"  Target OS:      {', '.join(self.target_os) if self.target_os else 'Any'}",
            f"  Required Privs: {', '.join(self.required_privileges) if self.required_privileges else 'N/A'}",
            f"  Required Access:{self.required_access}",
            f"  OPSEC Rating:   {self.opsec_rating}",
            f"  OPSEC Artifacts:{', '.join(self.opsec_artifacts) if self.opsec_artifacts else 'None'}",
            f"  Reliability:    {self.reliability}",
            f"  Cleanup:        {'Yes' if self.cleanup_supported else 'No'}",
            f"  Evasion Chain:  {', '.join(self.evasion_chain) if self.evasion_chain else 'None'}",
            sep,
        ]

        if self.options:
            lines.append("  Options:")
            lines.append(
                f"  {'Name':<20} {'Current':<20} {'Required':<10} {'Description'}"
            )
            lines.append(f"  {'----':<20} {'-------':<20} {'--------':<10} {'-----------'}")
            for opt in self.options.values():
                cur = str(opt.current) if opt.current is not None else ""
                req = "yes" if opt.required else "no"
                lines.append(
                    f"  {opt.name:<20} {cur:<20} {req:<10} {opt.description}"
                )
            lines.append(sep)

        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} "
            f"name={self.name!r} "
            f"opsec={self.opsec_rating!r} "
            f"reliability={self.reliability!r}>"
        )

    def __str__(self) -> str:
        return f"{self.name} - {self.description}"
