"""
winxploit.core.module_result - Module Execution Result Types
=============================================================

Typed containers that encapsulate everything a module produces during
``check()``, ``run()``, and ``cleanup()`` execution.  Every result object
is dataclass-based so it can be serialised, stored in the database, and
inspected by the event bus and reporting subsystems.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ArtifactType(StrEnum):
    """Known artifact types that modules may create on target systems."""

    FILE = "file"
    SERVICE = "service"
    REGISTRY = "registry"
    SCHEDULED_TASK = "scheduled_task"
    USER = "user"
    FIREWALL_RULE = "firewall_rule"
    WMI_SUBSCRIPTION = "wmi_subscription"
    NAMED_PIPE = "named_pipe"


class ArtifactAction(StrEnum):
    """Describes what happened to the artifact."""

    CREATED = "created"
    MODIFIED = "modified"
    UPLOADED = "uploaded"
    DELETED = "deleted"


class CleanupStatus(StrEnum):
    """Tracks the lifecycle of an artifact with respect to cleanup."""

    PENDING = "pending"
    CLEANED = "cleaned"
    FAILED = "failed"
    SKIPPED = "skipped"


# ---------------------------------------------------------------------------
# Artifact
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Artifact:
    """Represents a single forensic artifact left on a target system.

    Attributes:
        artifact_type:    Category of the artifact (file, service, etc.).
        path:             Filesystem path, registry key, or service name.
        action:           What the module did (created, modified, uploaded).
        cleanup_command:  Optional shell command that can revert the artifact.
        cleanup_status:   Current cleanup state.
        created_at:       UTC timestamp when the artifact was created.
        description:      Human-readable explanation of the artifact.
    """

    artifact_type: ArtifactType | str
    path: str
    action: ArtifactAction | str
    cleanup_command: str | None = None
    cleanup_status: CleanupStatus = CleanupStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    description: str = ""

    # -- Serialisation helpers -----------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "artifact_type": str(self.artifact_type),
            "path": self.path,
            "action": str(self.action),
            "cleanup_command": self.cleanup_command,
            "cleanup_status": str(self.cleanup_status),
            "created_at": self.created_at.isoformat(),
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Artifact:
        """Reconstruct an :class:`Artifact` from a dictionary."""
        return cls(
            artifact_type=data["artifact_type"],
            path=data["path"],
            action=data["action"],
            cleanup_command=data.get("cleanup_command"),
            cleanup_status=CleanupStatus(data.get("cleanup_status", "pending")),
            created_at=datetime.fromisoformat(data["created_at"])
            if "created_at" in data
            else datetime.now(UTC),
            description=data.get("description", ""),
        )


# ---------------------------------------------------------------------------
# CheckResult
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CheckResult:
    """Returned by ``BaseModule.check()`` to indicate target vulnerability status.

    Attributes:
        vulnerable:   ``True`` if the target appears exploitable.
        confidence:   A float between 0.0 (guess) and 1.0 (confirmed).
        details:      Free-form explanation of the assessment.
        requirements: List of unmet requirements, if any.
    """

    vulnerable: bool
    confidence: float = 0.0
    details: str = ""
    requirements: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"confidence must be between 0.0 and 1.0, got {self.confidence}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "vulnerable": self.vulnerable,
            "confidence": self.confidence,
            "details": self.details,
            "requirements": self.requirements,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CheckResult:
        """Reconstruct a :class:`CheckResult` from a dictionary."""
        return cls(
            vulnerable=data["vulnerable"],
            confidence=data.get("confidence", 0.0),
            details=data.get("details", ""),
            requirements=data.get("requirements", []),
        )

    @classmethod
    def not_vulnerable(cls, details: str = "") -> CheckResult:
        """Convenience factory for a negative result."""
        return cls(vulnerable=False, confidence=1.0, details=details)

    @classmethod
    def likely_vulnerable(cls, confidence: float, details: str = "") -> CheckResult:
        """Convenience factory for a positive result with a given confidence."""
        return cls(vulnerable=True, confidence=confidence, details=details)


# ---------------------------------------------------------------------------
# CredentialInfo (lightweight transfer object -- not the ORM model)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CredentialInfo:
    """A credential discovered during module execution.

    This is a *transfer* object used inside :class:`ModuleResult`.  The
    database layer converts it into the full ORM ``Credential`` model.

    Attributes:
        cred_type:  E.g. ``"plaintext"``, ``"ntlm_hash"``, ``"kerberos_ticket"``.
        domain:     Windows domain, or ``"."`` for local.
        username:   Account name.
        value:      The secret material (password, hash, ticket blob, etc.).
        source:     Free-form label indicating where the credential came from.
    """

    cred_type: str
    domain: str
    username: str
    value: str
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "cred_type": self.cred_type,
            "domain": self.domain,
            "username": self.username,
            "value": self.value,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CredentialInfo:
        """Reconstruct a :class:`CredentialInfo` from a dictionary."""
        return cls(
            cred_type=data["cred_type"],
            domain=data["domain"],
            username=data["username"],
            value=data["value"],
            source=data.get("source", ""),
        )


# ---------------------------------------------------------------------------
# SessionInfo (lightweight transfer object -- not the ORM model)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SessionInfo:
    """Describes a session opened as a side-effect of module execution.

    Attributes:
        session_id:      Identifier assigned by the session manager.
        host:            Target IP or hostname.
        transport:       Protocol used (e.g. ``"smb"``, ``"winrm"``).
        user_context:    ``DOMAIN\\user`` under which the session runs.
        integrity_level: Windows integrity level (e.g. ``"High"``).
    """

    session_id: int | str
    host: str
    transport: str
    user_context: str
    integrity_level: str = "Medium"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "session_id": self.session_id,
            "host": self.host,
            "transport": self.transport,
            "user_context": self.user_context,
            "integrity_level": self.integrity_level,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionInfo:
        """Reconstruct a :class:`SessionInfo` from a dictionary."""
        return cls(
            session_id=data["session_id"],
            host=data["host"],
            transport=data["transport"],
            user_context=data["user_context"],
            integrity_level=data.get("integrity_level", "Medium"),
        )


# ---------------------------------------------------------------------------
# ModuleResult
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ModuleResult:
    """Comprehensive result container returned by ``BaseModule.run()``.

    Captures every side-effect the module produced: output text, structured
    data, credentials, sessions, artifacts, and MITRE ATT&CK technique usage.

    Attributes:
        success:                Overall success flag.
        output:                 Human-readable textual output.
        structured_data:        Machine-readable data dictionary.
        credentials_found:      List of credentials harvested.
        sessions_opened:        List of sessions opened.
        artifacts_created:      List of forensic artifacts left on target.
        mitre_techniques_used:  MITRE ATT&CK technique IDs exercised.
        next_recommended:       Module names recommended to run next.
        start_time:             UTC timestamp when execution started.
        end_time:               UTC timestamp when execution finished.
        error:                  Error message if ``success`` is ``False``.
    """

    success: bool
    output: str = ""
    structured_data: dict[str, Any] = field(default_factory=dict)
    credentials_found: list[CredentialInfo] = field(default_factory=list)
    sessions_opened: list[SessionInfo] = field(default_factory=list)
    artifacts_created: list[Artifact] = field(default_factory=list)
    mitre_techniques_used: list[str] = field(default_factory=list)
    next_recommended: list[str] = field(default_factory=list)
    start_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    error: str = ""

    # -- Properties -----------------------------------------------------------

    @property
    def duration_seconds(self) -> float:
        """Wall-clock duration in seconds."""
        return (self.end_time - self.start_time).total_seconds()

    # -- Serialisation helpers -----------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "success": self.success,
            "output": self.output,
            "structured_data": self.structured_data,
            "credentials_found": [c.to_dict() for c in self.credentials_found],
            "sessions_opened": [s.to_dict() for s in self.sessions_opened],
            "artifacts_created": [a.to_dict() for a in self.artifacts_created],
            "mitre_techniques_used": self.mitre_techniques_used,
            "next_recommended": self.next_recommended,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_seconds": self.duration_seconds,
            "error": self.error,
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Serialise the result to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModuleResult:
        """Reconstruct a :class:`ModuleResult` from a dictionary."""
        return cls(
            success=data["success"],
            output=data.get("output", ""),
            structured_data=data.get("structured_data", {}),
            credentials_found=[
                CredentialInfo.from_dict(c) for c in data.get("credentials_found", [])
            ],
            sessions_opened=[
                SessionInfo.from_dict(s) for s in data.get("sessions_opened", [])
            ],
            artifacts_created=[
                Artifact.from_dict(a) for a in data.get("artifacts_created", [])
            ],
            mitre_techniques_used=data.get("mitre_techniques_used", []),
            next_recommended=data.get("next_recommended", []),
            start_time=datetime.fromisoformat(data["start_time"])
            if "start_time" in data
            else datetime.now(UTC),
            end_time=datetime.fromisoformat(data["end_time"])
            if "end_time" in data
            else datetime.now(UTC),
            error=data.get("error", ""),
        )

    # -- Convenience factories -----------------------------------------------

    @classmethod
    def failure(cls, error: str, output: str = "") -> ModuleResult:
        """Create a failed result with the given error message."""
        now = datetime.now(UTC)
        return cls(
            success=False,
            error=error,
            output=output,
            start_time=now,
            end_time=now,
        )

    @classmethod
    def ok(cls, output: str = "", **kwargs: Any) -> ModuleResult:
        """Create a successful result."""
        now = datetime.now(UTC)
        return cls(
            success=True,
            output=output,
            start_time=kwargs.pop("start_time", now),
            end_time=kwargs.pop("end_time", now),
            **kwargs,
        )
