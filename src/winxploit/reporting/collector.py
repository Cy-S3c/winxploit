"""
winxploit.reporting.collector - Report Data Collection & Aggregation
=====================================================================

Collects, aggregates, and structures engagement data from the workspace
database for consumption by report generators and exporters.

The :class:`ReportDataCollector` queries every repository (hosts, services,
sessions, credentials, module runs, attack paths, artifacts, events) and
returns structured dictionaries ready to be fed into the HTML, PDF, or
export pipelines.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from winxploit.database.models import (
    ArtifactRecord,
    AttackPath,
    Credential,
    EventLog,
    Finding,
    Host,
    Loot,
    ModuleRun,
)
from winxploit.database.models import (
    Session as SessionModel,
)
from winxploit.database.repository import (
    ArtifactRepository,
    AttackPathRepository,
    CredentialRepository,
    EventRepository,
    FindingRepository,
    HostRepository,
    LootRepository,
    ModuleRunRepository,
    ServiceRepository,
    SessionRepository,
)

logger = logging.getLogger("winxploit.reporting.collector")


# ---------------------------------------------------------------------------
# Data transfer objects for collected report data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class HostSummary:
    """Summarised view of a single host for reporting purposes."""

    id: int
    ip: str
    hostname: str | None
    os: str | None
    os_version: str | None
    domain: str | None
    is_domain_controller: bool
    first_seen: datetime
    last_seen: datetime
    services: list[dict[str, Any]] = field(default_factory=list)
    sessions: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    loot_items: list[dict[str, Any]] = field(default_factory=list)
    notes: str | None = None
    tags: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "ip": self.ip,
            "hostname": self.hostname,
            "os": self.os,
            "os_version": self.os_version,
            "domain": self.domain,
            "is_domain_controller": self.is_domain_controller,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "services": self.services,
            "sessions": self.sessions,
            "findings": self.findings,
            "loot_items": self.loot_items,
            "notes": self.notes,
            "tags": self.tags,
        }


@dataclass(slots=True)
class CredentialSummary:
    """Summarised view of a credential for reporting."""

    id: int
    cred_type: str
    domain: str | None
    username: str
    value: str
    source_module: str | None
    source_host_id: int | None
    obtained_at: datetime
    verified: bool
    verified_protocols: list[str] | None
    admin_on_hosts: list[str] | None
    notes: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "cred_type": self.cred_type,
            "domain": self.domain,
            "username": self.username,
            "value": self.value,
            "source_module": self.source_module,
            "source_host_id": self.source_host_id,
            "obtained_at": self.obtained_at.isoformat(),
            "verified": self.verified,
            "verified_protocols": self.verified_protocols,
            "admin_on_hosts": self.admin_on_hosts,
            "notes": self.notes,
        }


@dataclass(slots=True)
class SessionSummary:
    """Summarised view of a session for reporting."""

    id: int
    host_id: int
    host_ip: str | None
    transport: str
    user_context: str | None
    integrity_level: str | None
    status: str
    created_at: datetime
    last_active: datetime
    closed_at: datetime | None
    close_reason: str | None
    credential_id: int | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "host_id": self.host_id,
            "host_ip": self.host_ip,
            "transport": self.transport,
            "user_context": self.user_context,
            "integrity_level": self.integrity_level,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "last_active": self.last_active.isoformat(),
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "close_reason": self.close_reason,
            "credential_id": self.credential_id,
        }


@dataclass(slots=True)
class TimelineEvent:
    """A single event in the engagement timeline."""

    timestamp: datetime
    action: str
    severity: str
    operator: str | None
    module_name: str | None
    session_id: int | None
    data: dict[str, Any] | None
    event_id: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "action": self.action,
            "severity": self.severity,
            "operator": self.operator,
            "module_name": self.module_name,
            "session_id": self.session_id,
            "data": self.data,
            "event_id": self.event_id,
        }


@dataclass(slots=True)
class AttackPathSummary:
    """Summarised view of an attack path edge."""

    id: int
    source_state: str
    target_state: str
    technique: str
    module_name: str | None
    success_prob: float
    opsec_score: float
    speed_score: float
    composite_score: float
    prerequisites: dict[str, Any] | None
    notes: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "source_state": self.source_state,
            "target_state": self.target_state,
            "technique": self.technique,
            "module_name": self.module_name,
            "success_prob": self.success_prob,
            "opsec_score": self.opsec_score,
            "speed_score": self.speed_score,
            "composite_score": self.composite_score,
            "prerequisites": self.prerequisites,
            "notes": self.notes,
        }


@dataclass(slots=True)
class ArtifactSummary:
    """Summarised view of a forensic artifact."""

    id: int
    session_id: int | None
    module_name: str | None
    artifact_type: str
    path: str
    action: str
    cleanup_command: str | None
    cleanup_status: str
    created_at: datetime
    description: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "session_id": self.session_id,
            "module_name": self.module_name,
            "artifact_type": self.artifact_type,
            "path": self.path,
            "action": self.action,
            "cleanup_command": self.cleanup_command,
            "cleanup_status": self.cleanup_status,
            "created_at": self.created_at.isoformat(),
            "description": self.description,
        }


@dataclass(slots=True)
class ModuleRunSummary:
    """Summarised view of a module execution record."""

    id: int
    module_name: str
    session_id: int | None
    host_id: int | None
    started_at: datetime
    ended_at: datetime | None
    success: bool | None
    output: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "module_name": self.module_name,
            "session_id": self.session_id,
            "host_id": self.host_id,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "success": self.success,
            "output": self.output,
        }


@dataclass(slots=True)
class FindingSummary:
    """Summarised view of a security finding."""

    id: int
    host_id: int | None
    title: str
    severity: str
    description: str | None
    evidence: str | None
    mitre_techniques: list[str] | None
    remediation: str | None
    discovered_at: datetime
    module_name: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "id": self.id,
            "host_id": self.host_id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
            "mitre_techniques": self.mitre_techniques,
            "remediation": self.remediation,
            "discovered_at": self.discovered_at.isoformat(),
            "module_name": self.module_name,
        }


@dataclass(slots=True)
class EngagementStatistics:
    """High-level statistics for the entire engagement."""

    total_hosts: int = 0
    total_services: int = 0
    total_sessions: int = 0
    active_sessions: int = 0
    elevated_sessions: int = 0
    total_credentials: int = 0
    verified_credentials: int = 0
    unique_users_compromised: int = 0
    total_module_runs: int = 0
    successful_module_runs: int = 0
    failed_module_runs: int = 0
    unique_modules_used: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    info_findings: int = 0
    total_artifacts: int = 0
    pending_cleanup: int = 0
    cleaned_artifacts: int = 0
    total_loot: int = 0
    total_attack_paths: int = 0
    total_events: int = 0
    engagement_start: datetime | None = None
    engagement_end: datetime | None = None
    duration_hours: float = 0.0
    hosts_compromised: int = 0
    domain_controllers_found: int = 0
    mitre_techniques_used: list[str] = field(default_factory=list)
    credential_types: dict[str, int] = field(default_factory=dict)
    transport_types: dict[str, int] = field(default_factory=dict)
    event_severity_counts: dict[str, int] = field(default_factory=dict)
    finding_severity_counts: dict[str, int] = field(default_factory=dict)
    top_modules: list[tuple[str, int]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "total_hosts": self.total_hosts,
            "total_services": self.total_services,
            "total_sessions": self.total_sessions,
            "active_sessions": self.active_sessions,
            "elevated_sessions": self.elevated_sessions,
            "total_credentials": self.total_credentials,
            "verified_credentials": self.verified_credentials,
            "unique_users_compromised": self.unique_users_compromised,
            "total_module_runs": self.total_module_runs,
            "successful_module_runs": self.successful_module_runs,
            "failed_module_runs": self.failed_module_runs,
            "unique_modules_used": self.unique_modules_used,
            "total_findings": self.total_findings,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "medium_findings": self.medium_findings,
            "low_findings": self.low_findings,
            "info_findings": self.info_findings,
            "total_artifacts": self.total_artifacts,
            "pending_cleanup": self.pending_cleanup,
            "cleaned_artifacts": self.cleaned_artifacts,
            "total_loot": self.total_loot,
            "total_attack_paths": self.total_attack_paths,
            "total_events": self.total_events,
            "engagement_start": self.engagement_start.isoformat() if self.engagement_start else None,
            "engagement_end": self.engagement_end.isoformat() if self.engagement_end else None,
            "duration_hours": self.duration_hours,
            "hosts_compromised": self.hosts_compromised,
            "domain_controllers_found": self.domain_controllers_found,
            "mitre_techniques_used": self.mitre_techniques_used,
            "credential_types": self.credential_types,
            "transport_types": self.transport_types,
            "event_severity_counts": self.event_severity_counts,
            "finding_severity_counts": self.finding_severity_counts,
            "top_modules": [{"module": m, "count": c} for m, c in self.top_modules],
        }


# ---------------------------------------------------------------------------
# ReportDataCollector
# ---------------------------------------------------------------------------


class ReportDataCollector:
    """Aggregates workspace data into structured report sections.

    This collector queries every repository in the database and assembles
    the data into transfer objects suitable for report generators and
    exporters.

    Args:
        db_session: An active async SQLAlchemy session.
        workspace_name: The name of the current workspace (for metadata).
        operator_name: The operator / analyst name (for metadata).
    """

    def __init__(
        self,
        db_session: AsyncSession,
        *,
        workspace_name: str = "default",
        operator_name: str = "operator",
    ) -> None:
        self._session: AsyncSession = db_session
        self._workspace_name: str = workspace_name
        self._operator_name: str = operator_name

        # Repositories
        self._host_repo = HostRepository(db_session)
        self._service_repo = ServiceRepository(db_session)
        self._session_repo = SessionRepository(db_session)
        self._credential_repo = CredentialRepository(db_session)
        self._event_repo = EventRepository(db_session)
        self._loot_repo = LootRepository(db_session)
        self._module_run_repo = ModuleRunRepository(db_session)
        self._finding_repo = FindingRepository(db_session)
        self._artifact_repo = ArtifactRepository(db_session)
        self._attack_path_repo = AttackPathRepository(db_session)

    # -- Public collection methods -------------------------------------------

    async def collect_all(self) -> dict[str, Any]:
        """Collect all data sections and return a unified report data dict.

        Returns:
            A dictionary with keys for every report section:
            ``metadata``, ``statistics``, ``hosts``, ``credentials``,
            ``sessions``, ``module_runs``, ``findings``, ``timeline``,
            ``attack_paths``, ``artifacts``, ``loot``.
        """
        logger.info("Collecting all report data for workspace %r", self._workspace_name)

        hosts = await self.collect_hosts()
        credentials = await self.collect_credentials()
        sessions = await self.collect_sessions()
        module_runs = await self.collect_module_runs()
        findings = await self.collect_findings()
        timeline = await self.collect_timeline()
        attack_paths = await self.collect_attack_paths()
        artifacts = await self.collect_artifacts()
        loot = await self.collect_loot()
        statistics = await self.get_statistics()

        report_data: dict[str, Any] = {
            "metadata": {
                "workspace": self._workspace_name,
                "operator": self._operator_name,
                "generated_at": datetime.now(UTC).isoformat(),
                "framework_version": "0.1.0",
                "report_version": "1.0",
            },
            "statistics": statistics.to_dict(),
            "hosts": [h.to_dict() for h in hosts],
            "credentials": [c.to_dict() for c in credentials],
            "sessions": [s.to_dict() for s in sessions],
            "module_runs": [m.to_dict() for m in module_runs],
            "findings": [f.to_dict() for f in findings],
            "timeline": [t.to_dict() for t in timeline],
            "attack_paths": [a.to_dict() for a in attack_paths],
            "artifacts": [a.to_dict() for a in artifacts],
            "loot": loot,  # already a list of dicts
        }

        logger.info(
            "Report data collection complete: %d hosts, %d credentials, "
            "%d sessions, %d findings, %d events",
            len(hosts),
            len(credentials),
            len(sessions),
            len(findings),
            len(timeline),
        )
        return report_data

    async def collect_hosts(self) -> list[HostSummary]:
        """Collect and summarise all hosts in the workspace.

        Returns:
            A list of :class:`HostSummary` objects with nested services,
            sessions, findings, and loot.
        """
        hosts: Sequence[Host] = await self._host_repo.get_all()
        summaries: list[HostSummary] = []

        for host in hosts:
            services_data = [
                {
                    "id": svc.id,
                    "port": svc.port,
                    "protocol": svc.protocol,
                    "name": svc.name,
                    "version": svc.version,
                    "banner": svc.banner,
                    "state": svc.state,
                    "discovered_at": svc.discovered_at.isoformat() if svc.discovered_at else None,
                }
                for svc in (host.services or [])
            ]

            sessions_data = [
                {
                    "id": sess.id,
                    "transport": sess.transport,
                    "user_context": sess.user_context,
                    "integrity_level": sess.integrity_level,
                    "status": sess.status,
                    "created_at": sess.created_at.isoformat() if sess.created_at else None,
                }
                for sess in (host.sessions or [])
            ]

            findings_data = [
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity,
                    "description": finding.description,
                    "mitre_techniques": finding.mitre_techniques,
                    "remediation": finding.remediation,
                    "module_name": finding.module_name,
                }
                for finding in (host.findings or [])
            ]

            loot_data = [
                {
                    "id": item.id,
                    "loot_type": item.loot_type,
                    "path": item.path,
                    "description": item.description,
                    "module_name": item.module_name,
                    "collected_at": item.collected_at.isoformat() if item.collected_at else None,
                }
                for item in (host.loot_items or [])
            ]

            summaries.append(
                HostSummary(
                    id=host.id,
                    ip=host.ip,
                    hostname=host.hostname,
                    os=host.os,
                    os_version=host.os_version,
                    domain=host.domain,
                    is_domain_controller=host.is_domain_controller,
                    first_seen=host.first_seen,
                    last_seen=host.last_seen,
                    services=services_data,
                    sessions=sessions_data,
                    findings=findings_data,
                    loot_items=loot_data,
                    notes=host.notes,
                    tags=host.tags,
                )
            )

        logger.debug("Collected %d hosts", len(summaries))
        return summaries

    async def collect_credentials(self) -> list[CredentialSummary]:
        """Collect all credentials in the workspace.

        Returns:
            A list of :class:`CredentialSummary` objects.
        """
        creds: Sequence[Credential] = await self._credential_repo.get_all()
        summaries: list[CredentialSummary] = []

        for cred in creds:
            summaries.append(
                CredentialSummary(
                    id=cred.id,
                    cred_type=cred.cred_type,
                    domain=cred.domain,
                    username=cred.username,
                    value=cred.value,
                    source_module=cred.source_module,
                    source_host_id=cred.source_host_id,
                    obtained_at=cred.obtained_at,
                    verified=cred.verified,
                    verified_protocols=cred.verified_protocols,
                    admin_on_hosts=cred.admin_on_hosts,
                    notes=cred.notes,
                )
            )

        logger.debug("Collected %d credentials", len(summaries))
        return summaries

    async def collect_sessions(self) -> list[SessionSummary]:
        """Collect all sessions in the workspace.

        Returns:
            A list of :class:`SessionSummary` objects.
        """
        sessions: Sequence[SessionModel] = await self._session_repo.get_all()
        summaries: list[SessionSummary] = []

        for sess in sessions:
            host_ip: str | None = None
            if sess.host is not None:
                host_ip = sess.host.ip

            summaries.append(
                SessionSummary(
                    id=sess.id,
                    host_id=sess.host_id,
                    host_ip=host_ip,
                    transport=sess.transport,
                    user_context=sess.user_context,
                    integrity_level=sess.integrity_level,
                    status=sess.status,
                    created_at=sess.created_at,
                    last_active=sess.last_active,
                    closed_at=sess.closed_at,
                    close_reason=sess.close_reason,
                    credential_id=sess.credential_id,
                )
            )

        logger.debug("Collected %d sessions", len(summaries))
        return summaries

    async def collect_module_runs(self) -> list[ModuleRunSummary]:
        """Collect all module execution records.

        Returns:
            A list of :class:`ModuleRunSummary` objects.
        """
        runs: Sequence[ModuleRun] = await self._module_run_repo.get_all()
        summaries: list[ModuleRunSummary] = []

        for run in runs:
            summaries.append(
                ModuleRunSummary(
                    id=run.id,
                    module_name=run.module_name,
                    session_id=run.session_id,
                    host_id=run.host_id,
                    started_at=run.started_at,
                    ended_at=run.ended_at,
                    success=run.success,
                    output=run.output,
                )
            )

        logger.debug("Collected %d module runs", len(summaries))
        return summaries

    async def collect_findings(self) -> list[FindingSummary]:
        """Collect all security findings.

        Returns:
            A list of :class:`FindingSummary` objects.
        """
        findings: Sequence[Finding] = await self._finding_repo.get_all()
        summaries: list[FindingSummary] = []

        for finding in findings:
            mitre: list[str] | None = None
            if finding.mitre_techniques:
                if isinstance(finding.mitre_techniques, list):
                    mitre = finding.mitre_techniques
                elif isinstance(finding.mitre_techniques, dict):
                    mitre = list(finding.mitre_techniques.keys())

            summaries.append(
                FindingSummary(
                    id=finding.id,
                    host_id=finding.host_id,
                    title=finding.title,
                    severity=finding.severity,
                    description=finding.description,
                    evidence=finding.evidence,
                    mitre_techniques=mitre,
                    remediation=finding.remediation,
                    discovered_at=finding.discovered_at,
                    module_name=finding.module_name,
                )
            )

        logger.debug("Collected %d findings", len(summaries))
        return summaries

    async def collect_timeline(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 5000,
    ) -> list[TimelineEvent]:
        """Build a chronological event timeline.

        Args:
            since: Start of the time window (inclusive).
            until: End of the time window (inclusive).
            limit: Maximum number of events.

        Returns:
            A list of :class:`TimelineEvent` objects sorted oldest-first.
        """
        events: Sequence[EventLog] = await self._event_repo.get_timeline(
            since=since, until=until, limit=limit
        )
        timeline: list[TimelineEvent] = []

        for event in events:
            timeline.append(
                TimelineEvent(
                    timestamp=event.timestamp,
                    action=event.action,
                    severity=event.severity,
                    operator=event.operator,
                    module_name=event.module_name,
                    session_id=event.session_id,
                    data=event.data,
                    event_id=event.id,
                )
            )

        logger.debug("Collected %d timeline events", len(timeline))
        return timeline

    async def collect_attack_paths(self) -> list[AttackPathSummary]:
        """Collect all attack path edges from the privilege escalation graph.

        Returns:
            A list of :class:`AttackPathSummary` objects.
        """
        paths: Sequence[AttackPath] = await self._attack_path_repo.get_all()
        summaries: list[AttackPathSummary] = []

        for path in paths:
            summaries.append(
                AttackPathSummary(
                    id=path.id,
                    source_state=path.source_state,
                    target_state=path.target_state,
                    technique=path.technique,
                    module_name=path.module_name,
                    success_prob=path.success_prob,
                    opsec_score=path.opsec_score,
                    speed_score=path.speed_score,
                    composite_score=path.composite_score,
                    prerequisites=path.prerequisites,
                    notes=path.notes,
                )
            )

        logger.debug("Collected %d attack paths", len(summaries))
        return summaries

    async def collect_artifacts(self) -> list[ArtifactSummary]:
        """Collect all forensic artifact records.

        Returns:
            A list of :class:`ArtifactSummary` objects.
        """
        artifacts: Sequence[ArtifactRecord] = await self._artifact_repo.get_all()
        summaries: list[ArtifactSummary] = []

        for artifact in artifacts:
            summaries.append(
                ArtifactSummary(
                    id=artifact.id,
                    session_id=artifact.session_id,
                    module_name=artifact.module_name,
                    artifact_type=artifact.artifact_type,
                    path=artifact.path,
                    action=artifact.action,
                    cleanup_command=artifact.cleanup_command,
                    cleanup_status=artifact.cleanup_status,
                    created_at=artifact.created_at,
                    description=artifact.description,
                )
            )

        logger.debug("Collected %d artifacts", len(summaries))
        return summaries

    async def collect_loot(self) -> list[dict[str, Any]]:
        """Collect all captured loot items.

        Returns:
            A list of loot dictionaries.
        """
        loot_items: Sequence[Loot] = await self._loot_repo.get_all()
        results: list[dict[str, Any]] = []

        for item in loot_items:
            results.append(
                {
                    "id": item.id,
                    "host_id": item.host_id,
                    "session_id": item.session_id,
                    "module_name": item.module_name,
                    "loot_type": item.loot_type,
                    "path": item.path,
                    "description": item.description,
                    "data": item.data,
                    "collected_at": item.collected_at.isoformat() if item.collected_at else None,
                }
            )

        logger.debug("Collected %d loot items", len(results))
        return results

    async def get_statistics(self) -> EngagementStatistics:
        """Calculate high-level engagement statistics.

        Queries every repository to build aggregate metrics about the
        engagement: host counts, credential counts, session counts, module
        usage, finding severity breakdown, and more.

        Returns:
            An :class:`EngagementStatistics` dataclass.
        """
        stats = EngagementStatistics()

        # -- Hosts -----------------------------------------------------------
        hosts: Sequence[Host] = await self._host_repo.get_all()
        stats.total_hosts = len(hosts)
        stats.domain_controllers_found = sum(
            1 for h in hosts if h.is_domain_controller
        )

        # Count total services across all hosts
        total_services = 0
        for host in hosts:
            total_services += len(host.services) if host.services else 0
        stats.total_services = total_services

        # -- Sessions --------------------------------------------------------
        sessions: Sequence[SessionModel] = await self._session_repo.get_all()
        stats.total_sessions = len(sessions)
        stats.active_sessions = sum(1 for s in sessions if s.status == "active")
        stats.elevated_sessions = sum(
            1 for s in sessions
            if s.integrity_level and s.integrity_level.lower() in ("high", "system")
        )

        # Hosts with at least one session = "compromised"
        compromised_host_ids = {s.host_id for s in sessions}
        stats.hosts_compromised = len(compromised_host_ids)

        # Transport type distribution
        transport_counter: Counter[str] = Counter()
        for sess in sessions:
            transport_counter[sess.transport] += 1
        stats.transport_types = dict(transport_counter)

        # -- Credentials -----------------------------------------------------
        creds: Sequence[Credential] = await self._credential_repo.get_all()
        stats.total_credentials = len(creds)
        stats.verified_credentials = sum(1 for c in creds if c.verified)

        # Unique users
        unique_users: set[str] = set()
        cred_type_counter: Counter[str] = Counter()
        for cred in creds:
            user_key = f"{(cred.domain or '').lower()}\\{cred.username.lower()}"
            unique_users.add(user_key)
            cred_type_counter[cred.cred_type] += 1
        stats.unique_users_compromised = len(unique_users)
        stats.credential_types = dict(cred_type_counter)

        # -- Module Runs -----------------------------------------------------
        runs: Sequence[ModuleRun] = await self._module_run_repo.get_all()
        stats.total_module_runs = len(runs)
        stats.successful_module_runs = sum(1 for r in runs if r.success is True)
        stats.failed_module_runs = sum(1 for r in runs if r.success is False)

        module_counter: Counter[str] = Counter()
        for run in runs:
            module_counter[run.module_name] += 1
        stats.unique_modules_used = len(module_counter)
        stats.top_modules = module_counter.most_common(10)

        # -- Findings --------------------------------------------------------
        findings: Sequence[Finding] = await self._finding_repo.get_all()
        stats.total_findings = len(findings)

        severity_counter: Counter[str] = Counter()
        mitre_techniques: set[str] = set()
        for finding in findings:
            severity_counter[finding.severity.lower()] += 1
            if finding.mitre_techniques:
                if isinstance(finding.mitre_techniques, list):
                    mitre_techniques.update(finding.mitre_techniques)
                elif isinstance(finding.mitre_techniques, dict):
                    mitre_techniques.update(finding.mitre_techniques.keys())

        stats.critical_findings = severity_counter.get("critical", 0)
        stats.high_findings = severity_counter.get("high", 0)
        stats.medium_findings = severity_counter.get("medium", 0)
        stats.low_findings = severity_counter.get("low", 0)
        stats.info_findings = severity_counter.get("info", 0) + severity_counter.get("informational", 0)
        stats.finding_severity_counts = dict(severity_counter)
        stats.mitre_techniques_used = sorted(mitre_techniques)

        # -- Artifacts -------------------------------------------------------
        artifacts: Sequence[ArtifactRecord] = await self._artifact_repo.get_all()
        stats.total_artifacts = len(artifacts)
        stats.pending_cleanup = sum(
            1 for a in artifacts if a.cleanup_status == "pending"
        )
        stats.cleaned_artifacts = sum(
            1 for a in artifacts if a.cleanup_status == "cleaned"
        )

        # -- Loot ------------------------------------------------------------
        loot_items: Sequence[Loot] = await self._loot_repo.get_all()
        stats.total_loot = len(loot_items)

        # -- Attack Paths ----------------------------------------------------
        attack_paths: Sequence[AttackPath] = await self._attack_path_repo.get_all()
        stats.total_attack_paths = len(attack_paths)

        # Also collect MITRE techniques from attack paths
        for ap in attack_paths:
            if ap.technique:
                mitre_techniques.add(ap.technique)
        stats.mitre_techniques_used = sorted(mitre_techniques)

        # -- Events ----------------------------------------------------------
        events: Sequence[EventLog] = await self._event_repo.get_timeline(limit=10000)
        stats.total_events = len(events)

        event_severity_counter: Counter[str] = Counter()
        for evt in events:
            event_severity_counter[evt.severity] += 1
        stats.event_severity_counts = dict(event_severity_counter)

        # -- Engagement time window ------------------------------------------
        all_timestamps: list[datetime] = []
        for host in hosts:
            if host.first_seen:
                all_timestamps.append(host.first_seen)
            if host.last_seen:
                all_timestamps.append(host.last_seen)
        for sess in sessions:
            if sess.created_at:
                all_timestamps.append(sess.created_at)
            if sess.closed_at:
                all_timestamps.append(sess.closed_at)
        for evt in events:
            if evt.timestamp:
                all_timestamps.append(evt.timestamp)

        if all_timestamps:
            stats.engagement_start = min(all_timestamps)
            stats.engagement_end = max(all_timestamps)
            delta = stats.engagement_end - stats.engagement_start
            stats.duration_hours = round(delta.total_seconds() / 3600, 2)

        logger.info(
            "Statistics: %d hosts, %d creds, %d sessions, %d findings, "
            "%d module runs (%.1f%% success)",
            stats.total_hosts,
            stats.total_credentials,
            stats.total_sessions,
            stats.total_findings,
            stats.total_module_runs,
            (stats.successful_module_runs / max(stats.total_module_runs, 1)) * 100,
        )
        return stats
