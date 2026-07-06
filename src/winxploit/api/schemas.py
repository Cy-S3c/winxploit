"""
winxploit.api.schemas - Pydantic Models for Request/Response
=============================================================

Defines all Pydantic v2 models used for request validation and response
serialisation across the Winxploit REST API.  Every route handler accepts
and returns these schemas rather than raw dicts.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from typing import Any

try:
    from pydantic import BaseModel, Field
except ImportError:  # pragma: no cover
    raise ImportError(
        "pydantic is required for the API layer. "
        "Install it with: pip install pydantic>=2.0"
    ) from None


# ---------------------------------------------------------------------------
# Shared / generic
# ---------------------------------------------------------------------------


class PaginationParams(BaseModel):
    """Shared query-parameter model for paginated endpoints."""

    offset: int = Field(0, ge=0, description="Number of records to skip.")
    limit: int = Field(50, ge=1, le=500, description="Maximum records to return.")


class StatusResponse(BaseModel):
    """Generic status envelope used by mutation endpoints."""

    ok: bool
    message: str = ""
    data: dict[str, Any] | None = None


class ErrorResponse(BaseModel):
    """Standard error envelope."""

    detail: str
    code: str | None = None


# ---------------------------------------------------------------------------
# Module schemas
# ---------------------------------------------------------------------------


class ModuleOptionInfo(BaseModel):
    """Describes a single configurable option on a module."""

    name: str
    description: str
    option_type: str
    required: bool
    default: Any | None = None
    current: Any | None = None
    choices: list[str] | None = None


class ModuleInfo(BaseModel):
    """Full metadata for a loaded module."""

    name: str
    path: str = ""
    description: str
    authors: list[str] = []
    references: list[str] = []
    mitre_attack: list[str] = []
    target_os: list[str] = []
    required_privileges: list[str] = []
    required_access: str = ""
    opsec_rating: str = ""
    opsec_artifacts: list[str] = []
    reliability: str = ""
    cleanup_supported: bool = False
    evasion_chain: list[str] = []
    options: list[ModuleOptionInfo] = []


class ModuleListItem(BaseModel):
    """Abbreviated module entry for listing endpoints."""

    name: str
    path: str = ""
    description: str
    opsec_rating: str = ""
    reliability: str = ""
    target_os: list[str] = []


class ModuleRunRequest(BaseModel):
    """Body payload for ``POST /modules/{path}/run``."""

    options: dict[str, Any] = Field(default_factory=dict)
    session_id: int | None = None
    timeout: int = Field(300, ge=1, le=3600)


class ModuleCheckRequest(BaseModel):
    """Body payload for ``POST /modules/{path}/check``."""

    options: dict[str, Any] = Field(default_factory=dict)
    session_id: int | None = None


class ModuleRunResponse(BaseModel):
    """Response body after module execution."""

    success: bool
    output: str = ""
    error: str = ""
    structured_data: dict[str, Any] = Field(default_factory=dict)
    credentials_found: list[dict[str, Any]] = []
    sessions_opened: list[dict[str, Any]] = []
    artifacts_created: list[dict[str, Any]] = []
    mitre_techniques_used: list[str] = []
    next_recommended: list[str] = []
    start_time: str | None = None
    end_time: str | None = None
    duration_seconds: float | None = None


class ModuleCheckResponse(BaseModel):
    """Response body after module check."""

    vulnerable: bool
    confidence: float = 0.0
    details: str = ""
    requirements: list[str] = []


# ---------------------------------------------------------------------------
# Session schemas
# ---------------------------------------------------------------------------


class SessionInfo(BaseModel):
    """Full session detail."""

    id: int
    host: str
    transport: str
    user_context: str = ""
    integrity_level: str = ""
    status: str = ""
    credential_id: int | None = None
    created_at: str | None = None
    last_active: str | None = None
    tags: list[str] = []
    os_info: dict[str, Any] = Field(default_factory=dict)
    privileges: list[str] = []


class SessionCreateRequest(BaseModel):
    """Body payload for ``POST /sessions``."""

    host: str
    protocol: str
    credential_id: int | None = None
    username: str | None = None
    password: str | None = None
    domain: str | None = None
    port: int | None = None
    ssl: bool = False
    ssl_verify: bool = False
    tags: list[str] = []
    auto_detect: bool = False


class SessionExecuteRequest(BaseModel):
    """Body payload for ``POST /sessions/{id}/execute``."""

    command: str
    timeout: int = Field(30, ge=1, le=600)


class SessionExecuteResponse(BaseModel):
    """Response body for command execution in a session."""

    success: bool
    stdout: str = ""
    stderr: str = ""
    return_code: int | None = None


# ---------------------------------------------------------------------------
# Host schemas
# ---------------------------------------------------------------------------


class ServiceInfo(BaseModel):
    """Embedded service detail inside a host response."""

    id: int
    port: int
    protocol: str = "tcp"
    name: str | None = None
    version: str | None = None
    banner: str | None = None
    state: str = "open"
    info: str | None = None
    discovered_at: str | None = None


class HostInfo(BaseModel):
    """Full host detail."""

    id: int
    ip: str
    hostname: str | None = None
    os: str | None = None
    os_version: str | None = None
    os_build: str | None = None
    architecture: str | None = None
    domain: str | None = None
    is_domain_controller: bool = False
    first_seen: str | None = None
    last_seen: str | None = None
    notes: str | None = None
    tags: dict[str, Any] | None = None
    services: list[ServiceInfo] = []


class HostCreateRequest(BaseModel):
    """Body payload for ``POST /hosts``."""

    ip: str
    hostname: str | None = None
    os: str | None = None
    os_version: str | None = None
    os_build: str | None = None
    architecture: str | None = None
    domain: str | None = None
    is_domain_controller: bool = False
    notes: str | None = None
    tags: dict[str, Any] | None = None


class HostUpdateRequest(BaseModel):
    """Body payload for ``PUT /hosts/{id}``."""

    hostname: str | None = None
    os: str | None = None
    os_version: str | None = None
    os_build: str | None = None
    architecture: str | None = None
    domain: str | None = None
    is_domain_controller: bool | None = None
    notes: str | None = None
    tags: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Credential schemas
# ---------------------------------------------------------------------------


class CredentialInfo(BaseModel):
    """Full credential detail."""

    id: int
    cred_type: str
    domain: str | None = None
    username: str
    value: str
    source_module: str | None = None
    source_session_id: int | None = None
    source_host_id: int | None = None
    obtained_at: str | None = None
    verified: bool = False
    verified_protocols: Any | None = None
    admin_on_hosts: Any | None = None
    notes: str | None = None
    tags: dict[str, Any] | None = None


class CredentialCreateRequest(BaseModel):
    """Body payload for ``POST /credentials``."""

    cred_type: str
    username: str
    value: str
    domain: str | None = None
    source_module: str | None = None
    source_session_id: int | None = None
    source_host_id: int | None = None
    notes: str | None = None
    tags: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Workspace schemas
# ---------------------------------------------------------------------------


class WorkspaceInfo(BaseModel):
    """Full workspace detail."""

    id: int
    name: str
    description: str | None = None
    created_at: str | None = None
    target_range: str | None = None
    db_path: str | None = None


class WorkspaceCreateRequest(BaseModel):
    """Body payload for ``POST /workspaces``."""

    name: str
    description: str | None = None
    target_range: str | None = None


# ---------------------------------------------------------------------------
# Loot schemas
# ---------------------------------------------------------------------------


class LootInfo(BaseModel):
    """Full loot item detail."""

    id: int
    host_id: int | None = None
    session_id: int | None = None
    module_name: str | None = None
    loot_type: str
    path: str | None = None
    description: str | None = None
    data: dict[str, Any] | None = None
    collected_at: str | None = None


class LootCreateRequest(BaseModel):
    """Body payload for ``POST /loot``."""

    loot_type: str
    host_id: int | None = None
    session_id: int | None = None
    module_name: str | None = None
    path: str | None = None
    description: str | None = None
    data: dict[str, Any] | None = None


class LootUpdateRequest(BaseModel):
    """Body payload for ``PUT /loot/{id}``."""

    loot_type: str | None = None
    path: str | None = None
    description: str | None = None
    data: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Report schemas
# ---------------------------------------------------------------------------


class ReportRequest(BaseModel):
    """Body payload for report generation endpoints."""

    title: str = "Winxploit Engagement Report"
    include_hosts: bool = True
    include_credentials: bool = True
    include_sessions: bool = True
    include_loot: bool = True
    include_findings: bool = True
    include_timeline: bool = True
    host_ids: list[int] | None = None
    date_from: str | None = None
    date_to: str | None = None


class ReportResponse(BaseModel):
    """Response after a report generation request."""

    report_id: str
    format: str
    status: str = "generated"
    download_url: str | None = None
    size_bytes: int | None = None
    generated_at: str | None = None


# ---------------------------------------------------------------------------
# API Key schemas
# ---------------------------------------------------------------------------


class APIKeyInfo(BaseModel):
    """Public-facing API key metadata (never includes the raw key)."""

    key_id: str
    name: str
    scopes: list[str] = []
    created_at: str | None = None
    expires_at: str | None = None
    is_active: bool = True


class APIKeyCreateRequest(BaseModel):
    """Body payload for creating a new API key."""

    name: str
    scopes: list[str] = Field(default_factory=lambda: ["read"])
    expires_in_days: int | None = None


class APIKeyCreateResponse(BaseModel):
    """Response after creating an API key (includes the raw key exactly once)."""

    key_id: str
    name: str
    api_key: str  # Shown only once at creation time.
    scopes: list[str] = []
    created_at: str | None = None
    expires_at: str | None = None


# ---------------------------------------------------------------------------
# WebSocket schemas
# ---------------------------------------------------------------------------


class WSSubscribeMessage(BaseModel):
    """Client -> server message to subscribe to event patterns."""

    action: str = "subscribe"
    patterns: list[str] = Field(default_factory=lambda: ["*"])


class WSEventMessage(BaseModel):
    """Server -> client message containing an event."""

    type: str = "event"
    name: str
    data: dict[str, Any] = Field(default_factory=dict)
    timestamp: str | None = None
    event_id: str | None = None
    source: str | None = None
