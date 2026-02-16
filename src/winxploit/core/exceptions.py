"""
winxploit.core.exceptions - Custom Exception Hierarchy
======================================================

Provides a structured exception hierarchy so that callers can catch errors at
the granularity level that suits their needs -- from the broad
:class:`WinxploitError` base down to specific operational faults such as
:class:`ModuleLoadError` or :class:`SessionNotFoundError`.
"""

from __future__ import annotations


class WinxploitError(Exception):
    """Root exception for the entire Winxploit framework.

    All framework-specific exceptions inherit from this class, allowing
    consumers to catch *every* Winxploit error with a single handler when
    appropriate.
    """

    def __init__(self, message: str = "", *, details: str | None = None) -> None:
        self.message: str = message
        self.details: str | None = details
        super().__init__(message)

    def __str__(self) -> str:
        base = self.message or self.__class__.__name__
        if self.details:
            return f"{base} -- {self.details}"
        return base


# ---------------------------------------------------------------------------
# Module errors
# ---------------------------------------------------------------------------


class ModuleError(WinxploitError):
    """Base error for anything module-related."""


class ModuleLoadError(ModuleError):
    """Raised when a module cannot be discovered, imported, or instantiated."""

    def __init__(
        self,
        message: str = "Failed to load module",
        *,
        module_path: str | None = None,
        details: str | None = None,
    ) -> None:
        self.module_path: str | None = module_path
        super().__init__(message, details=details)


class ModuleExecutionError(ModuleError):
    """Raised when a loaded module fails during ``run()`` or ``check()``."""

    def __init__(
        self,
        message: str = "Module execution failed",
        *,
        module_name: str | None = None,
        details: str | None = None,
    ) -> None:
        self.module_name: str | None = module_name
        super().__init__(message, details=details)


class ModuleValidationError(ModuleError):
    """Raised when a module's options fail validation before execution."""

    def __init__(
        self,
        message: str = "Module validation failed",
        *,
        errors: list[str] | None = None,
        details: str | None = None,
    ) -> None:
        self.errors: list[str] = errors or []
        super().__init__(message, details=details)


# ---------------------------------------------------------------------------
# Transport errors
# ---------------------------------------------------------------------------


class TransportError(WinxploitError):
    """Base error for the transport / protocol layer."""


class ConnectionError(TransportError):  # noqa: A001 — intentional shadow of builtin
    """Raised when a network connection cannot be established or is lost."""

    def __init__(
        self,
        message: str = "Connection failed",
        *,
        host: str | None = None,
        port: int | None = None,
        details: str | None = None,
    ) -> None:
        self.host: str | None = host
        self.port: int | None = port
        super().__init__(message, details=details)


class AuthenticationError(TransportError):
    """Raised when credentials are rejected by the target."""

    def __init__(
        self,
        message: str = "Authentication failed",
        *,
        host: str | None = None,
        username: str | None = None,
        details: str | None = None,
    ) -> None:
        self.host: str | None = host
        self.username: str | None = username
        super().__init__(message, details=details)


# ---------------------------------------------------------------------------
# Session errors
# ---------------------------------------------------------------------------


class SessionError(WinxploitError):
    """Base error for session management."""


class SessionNotFoundError(SessionError):
    """Raised when referencing a session ID that does not exist."""

    def __init__(
        self,
        message: str = "Session not found",
        *,
        session_id: int | str | None = None,
        details: str | None = None,
    ) -> None:
        self.session_id: int | str | None = session_id
        super().__init__(message, details=details)


# ---------------------------------------------------------------------------
# Credential errors
# ---------------------------------------------------------------------------


class CredentialError(WinxploitError):
    """Raised for credential-store or credential-handling failures."""


# ---------------------------------------------------------------------------
# Database errors
# ---------------------------------------------------------------------------


class DatabaseError(WinxploitError):
    """Raised for any database-layer failure (connection, query, migration)."""


# ---------------------------------------------------------------------------
# Configuration errors
# ---------------------------------------------------------------------------


class ConfigError(WinxploitError):
    """Raised when configuration loading, parsing, or validation fails."""


# ---------------------------------------------------------------------------
# Workspace errors
# ---------------------------------------------------------------------------


class WorkspaceError(WinxploitError):
    """Raised for workspace creation, switch, or deletion failures."""
