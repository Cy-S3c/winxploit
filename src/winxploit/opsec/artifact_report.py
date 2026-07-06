"""
winxploit.opsec.artifact_report - Artifact Reporting and Export
===============================================================

Generates comprehensive reports of all tracked artifacts from an
engagement.  Supports multiple output formats including plain text,
Markdown, CSV, JSON, and Rich console tables.

Reports include per-host summaries, artifact inventories, cleanup
status breakdowns, and module attribution -- essential for engagement
documentation and client deliverables.

Usage::

    from winxploit.opsec.artifact_registry import ArtifactRegistry
    from winxploit.opsec.artifact_report import ArtifactReporter

    reporter = ArtifactReporter()
    report = reporter.generate(registry)
    print(report.to_text())
    report.to_csv("/tmp/artifacts.csv")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import csv
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.core.module_result import (
    CleanupStatus,
)
from winxploit.opsec.artifact_registry import (
    ArtifactRegistry,
    ArtifactStats,
    TrackedArtifact,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class HostArtifactSummary:
    """Per-host summary of artifacts.

    Attributes
    ----------
    host:
        Target host IP or hostname.
    total:
        Total number of artifacts on this host.
    pending:
        Number of artifacts still pending cleanup.
    cleaned:
        Number of successfully cleaned artifacts.
    failed:
        Number of artifacts where cleanup failed.
    skipped:
        Number of artifacts that were skipped.
    modules_involved:
        Set of module names that created artifacts on this host.
    artifact_types:
        Set of artifact types present on this host.
    """

    host: str
    total: int = 0
    pending: int = 0
    cleaned: int = 0
    failed: int = 0
    skipped: int = 0
    modules_involved: list[str] = field(default_factory=list)
    artifact_types: list[str] = field(default_factory=list)

    @property
    def clean_rate(self) -> float:
        """Return the cleanup completion rate as a percentage.

        Returns 100.0 if there are no artifacts.
        """
        if self.total == 0:
            return 100.0
        return (self.cleaned / self.total) * 100.0

    @property
    def needs_attention(self) -> bool:
        """Return ``True`` if there are pending or failed artifacts."""
        return self.pending > 0 or self.failed > 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "host": self.host,
            "total": self.total,
            "pending": self.pending,
            "cleaned": self.cleaned,
            "failed": self.failed,
            "skipped": self.skipped,
            "clean_rate": round(self.clean_rate, 1),
            "modules_involved": list(self.modules_involved),
            "artifact_types": list(self.artifact_types),
        }

    def __str__(self) -> str:
        return (
            f"{self.host}: {self.total} artifacts "
            f"(P:{self.pending} C:{self.cleaned} F:{self.failed} "
            f"S:{self.skipped})"
        )


@dataclass
class ArtifactReport:
    """Complete artifact report for an engagement.

    Attributes
    ----------
    summary:
        Aggregated statistics across all artifacts.
    artifacts:
        Full list of tracked artifacts included in the report.
    hosts:
        Per-host summaries.
    generated_at:
        UTC timestamp when the report was generated.
    workspace:
        Workspace name from the registry.
    """

    summary: ArtifactStats
    artifacts: list[TrackedArtifact] = field(default_factory=list)
    hosts: list[HostArtifactSummary] = field(default_factory=list)
    generated_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    workspace: str = "default"

    # -- Text output --------------------------------------------------------

    def to_text(self) -> str:
        """Generate a plain-text report with formatted tables.

        Returns
        -------
        str
            Plain-text report suitable for terminal output or log files.
        """
        lines: list[str] = []
        sep = "=" * 72

        lines.append(sep)
        lines.append("ARTIFACT TRACKING REPORT")
        lines.append(sep)
        lines.append(f"Workspace:  {self.workspace}")
        lines.append(f"Generated:  {self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f"Total:      {self.summary.total} artifacts")
        lines.append("")

        # Summary section.
        lines.append("-" * 72)
        lines.append("SUMMARY")
        lines.append("-" * 72)
        lines.append(f"  Pending:  {self.summary.pending_count}")
        lines.append(f"  Cleaned:  {self.summary.cleaned_count}")
        lines.append(f"  Failed:   {self.summary.failed_count}")
        lines.append(
            f"  Skipped:  "
            f"{self.summary.total - self.summary.pending_count - self.summary.cleaned_count - self.summary.failed_count}"
        )
        lines.append("")

        # By type.
        if self.summary.by_type:
            lines.append("  By Type:")
            for type_name, count in sorted(self.summary.by_type.items()):
                lines.append(f"    {type_name:<20s} {count:>4d}")
            lines.append("")

        # By host.
        if self.summary.by_host:
            lines.append("  By Host:")
            for host, count in sorted(
                self.summary.by_host.items(),
                key=lambda x: -x[1],
            ):
                lines.append(f"    {host:<30s} {count:>4d}")
            lines.append("")

        # Per-host detail.
        if self.hosts:
            lines.append("-" * 72)
            lines.append("HOST DETAILS")
            lines.append("-" * 72)
            for host_summary in self.hosts:
                lines.append("")
                lines.append(f"  Host: {host_summary.host}")
                lines.append(
                    f"    Total: {host_summary.total}  |  "
                    f"Pending: {host_summary.pending}  |  "
                    f"Cleaned: {host_summary.cleaned}  |  "
                    f"Failed: {host_summary.failed}"
                )
                if host_summary.modules_involved:
                    lines.append(
                        f"    Modules: {', '.join(host_summary.modules_involved)}"
                    )
                if host_summary.artifact_types:
                    lines.append(
                        f"    Types:   {', '.join(host_summary.artifact_types)}"
                    )
            lines.append("")

        # Artifact list.
        if self.artifacts:
            lines.append("-" * 72)
            lines.append("ARTIFACTS")
            lines.append("-" * 72)

            # Header.
            lines.append(
                f"  {'ID':<10s} {'Host':<16s} {'Type':<18s} "
                f"{'Status':<10s} {'Path'}"
            )
            lines.append("  " + "-" * 68)

            for tracked in self.artifacts:
                artifact_id_short = tracked.artifact_id[:8]
                type_str = str(tracked.artifact.artifact_type)
                status_str = str(tracked.artifact.cleanup_status)
                path = tracked.artifact.path

                # Truncate long paths.
                if len(path) > 38:
                    path = "..." + path[-35:]

                lines.append(
                    f"  {artifact_id_short:<10s} {tracked.host:<16s} "
                    f"{type_str:<18s} {status_str:<10s} {path}"
                )

            lines.append("")

        # Pending artifacts requiring attention.
        pending = [a for a in self.artifacts if a.is_pending]
        if pending:
            lines.append("-" * 72)
            lines.append(f"PENDING ARTIFACTS ({len(pending)} remaining)")
            lines.append("-" * 72)
            for tracked in pending:
                lines.append(
                    f"  [{tracked.artifact_id[:8]}] "
                    f"{tracked.host} - "
                    f"{tracked.artifact.artifact_type}: "
                    f"{tracked.artifact.path}"
                )
                if tracked.artifact.cleanup_command:
                    lines.append(
                        f"    Cleanup: {tracked.artifact.cleanup_command}"
                    )
            lines.append("")

        # Failed artifacts.
        failed = [a for a in self.artifacts if a.is_failed]
        if failed:
            lines.append("-" * 72)
            lines.append(f"FAILED CLEANUPS ({len(failed)} artifacts)")
            lines.append("-" * 72)
            for tracked in failed:
                lines.append(
                    f"  [{tracked.artifact_id[:8]}] "
                    f"{tracked.host} - "
                    f"{tracked.artifact.artifact_type}: "
                    f"{tracked.artifact.path}"
                )
                if tracked.last_error:
                    lines.append(f"    Error: {tracked.last_error}")
                lines.append(
                    f"    Attempts: {tracked.cleanup_attempts}"
                )
            lines.append("")

        lines.append(sep)
        lines.append(f"End of report -- {self.summary.total} artifacts tracked")
        lines.append(sep)

        return "\n".join(lines)

    # -- Markdown output ----------------------------------------------------

    def to_markdown(self) -> str:
        """Generate a Markdown-formatted report.

        Returns
        -------
        str
            Markdown report suitable for documentation.
        """
        lines: list[str] = []

        lines.append("# Artifact Tracking Report")
        lines.append("")
        lines.append(f"- **Workspace:** {self.workspace}")
        lines.append(
            f"- **Generated:** "
            f"{self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}"
        )
        lines.append(f"- **Total Artifacts:** {self.summary.total}")
        lines.append("")

        # Summary.
        lines.append("## Summary")
        lines.append("")
        lines.append("| Status | Count |")
        lines.append("|--------|-------|")
        lines.append(f"| Pending | {self.summary.pending_count} |")
        lines.append(f"| Cleaned | {self.summary.cleaned_count} |")
        lines.append(f"| Failed | {self.summary.failed_count} |")

        skipped = (
            self.summary.total
            - self.summary.pending_count
            - self.summary.cleaned_count
            - self.summary.failed_count
        )
        lines.append(f"| Skipped | {skipped} |")
        lines.append("")

        # By type.
        if self.summary.by_type:
            lines.append("### By Artifact Type")
            lines.append("")
            lines.append("| Type | Count |")
            lines.append("|------|-------|")
            for type_name, count in sorted(self.summary.by_type.items()):
                lines.append(f"| {type_name} | {count} |")
            lines.append("")

        # Host details.
        if self.hosts:
            lines.append("## Host Details")
            lines.append("")
            lines.append(
                "| Host | Total | Pending | Cleaned | Failed | Modules |"
            )
            lines.append(
                "|------|-------|---------|---------|--------|---------|"
            )
            for host_summary in self.hosts:
                modules = ", ".join(host_summary.modules_involved) or "N/A"
                lines.append(
                    f"| {host_summary.host} "
                    f"| {host_summary.total} "
                    f"| {host_summary.pending} "
                    f"| {host_summary.cleaned} "
                    f"| {host_summary.failed} "
                    f"| {modules} |"
                )
            lines.append("")

        # Artifact inventory.
        if self.artifacts:
            lines.append("## Artifact Inventory")
            lines.append("")
            lines.append(
                "| ID | Host | Type | Status | Path | Module |"
            )
            lines.append(
                "|----|------|------|--------|------|--------|"
            )
            for tracked in self.artifacts:
                artifact_id_short = tracked.artifact_id[:8]
                type_str = str(tracked.artifact.artifact_type)
                status_str = str(tracked.artifact.cleanup_status)
                path = tracked.artifact.path
                module = tracked.module_name or "N/A"

                # Escape pipe characters in path.
                path_escaped = path.replace("|", "\\|")

                lines.append(
                    f"| `{artifact_id_short}` "
                    f"| {tracked.host} "
                    f"| {type_str} "
                    f"| {status_str} "
                    f"| `{path_escaped}` "
                    f"| {module} |"
                )
            lines.append("")

        # Pending and failed sections.
        pending = [a for a in self.artifacts if a.is_pending]
        if pending:
            lines.append("## Pending Artifacts")
            lines.append("")
            lines.append(
                f"> **{len(pending)} artifact(s)** require cleanup."
            )
            lines.append("")
            for tracked in pending:
                lines.append(
                    f"- **{tracked.artifact_id[:8]}** -- "
                    f"`{tracked.artifact.path}` on {tracked.host} "
                    f"({tracked.artifact.artifact_type})"
                )
                if tracked.artifact.cleanup_command:
                    lines.append(
                        f"  - Cleanup: `{tracked.artifact.cleanup_command}`"
                    )
            lines.append("")

        failed = [a for a in self.artifacts if a.is_failed]
        if failed:
            lines.append("## Failed Cleanups")
            lines.append("")
            lines.append(
                f"> **{len(failed)} artifact(s)** failed cleanup."
            )
            lines.append("")
            for tracked in failed:
                lines.append(
                    f"- **{tracked.artifact_id[:8]}** -- "
                    f"`{tracked.artifact.path}` on {tracked.host}"
                )
                if tracked.last_error:
                    lines.append(f"  - Error: {tracked.last_error}")
                lines.append(
                    f"  - Attempts: {tracked.cleanup_attempts}"
                )
            lines.append("")

        return "\n".join(lines)

    # -- CSV export ---------------------------------------------------------

    def to_csv(self, path: str | Path) -> None:
        """Export artifacts to a CSV file.

        Parameters
        ----------
        path:
            Filesystem path where the CSV file will be written.
        """
        csv_path = Path(path)
        csv_path.parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "artifact_id",
            "host",
            "artifact_type",
            "path",
            "action",
            "cleanup_status",
            "cleanup_command",
            "module_name",
            "session_id",
            "description",
            "registered_at",
            "cleaned_at",
            "cleanup_attempts",
            "last_error",
        ]

        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()

            for tracked in self.artifacts:
                writer.writerow({
                    "artifact_id": tracked.artifact_id,
                    "host": tracked.host,
                    "artifact_type": str(tracked.artifact.artifact_type),
                    "path": tracked.artifact.path,
                    "action": str(tracked.artifact.action),
                    "cleanup_status": str(tracked.artifact.cleanup_status),
                    "cleanup_command": tracked.artifact.cleanup_command or "",
                    "module_name": tracked.module_name or "",
                    "session_id": tracked.session_id or "",
                    "description": tracked.artifact.description,
                    "registered_at": tracked.registered_at.isoformat(),
                    "cleaned_at": tracked.cleaned_at.isoformat()
                    if tracked.cleaned_at
                    else "",
                    "cleanup_attempts": tracked.cleanup_attempts,
                    "last_error": tracked.last_error or "",
                })

        logger.info(
            "Exported %d artifacts to CSV: %s",
            len(self.artifacts),
            csv_path,
        )

    # -- JSON export --------------------------------------------------------

    def to_json(self, path: str | Path) -> None:
        """Export the full report to a JSON file.

        Parameters
        ----------
        path:
            Filesystem path where the JSON file will be written.
        """
        json_path = Path(path)
        json_path.parent.mkdir(parents=True, exist_ok=True)

        data = {
            "workspace": self.workspace,
            "generated_at": self.generated_at.isoformat(),
            "summary": self.summary.to_dict(),
            "hosts": [h.to_dict() for h in self.hosts],
            "artifacts": [a.to_dict() for a in self.artifacts],
        }

        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)

        logger.info(
            "Exported report to JSON: %s", json_path
        )

    # -- Rich console table -------------------------------------------------

    def to_rich_table(self) -> Any:
        """Generate a Rich :class:`~rich.table.Table` for console display.

        Returns
        -------
        rich.table.Table
            A Rich Table object ready for console rendering.  Returns
            ``None`` if the ``rich`` library is not installed.
        """
        try:
            from rich.table import Table
        except ImportError:
            logger.warning(
                "rich library not installed; cannot generate Rich table"
            )
            return None

        table = Table(
            title=f"Artifact Report -- {self.workspace}",
            caption=(
                f"Generated: "
                f"{self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')} | "
                f"Total: {self.summary.total} | "
                f"Pending: {self.summary.pending_count} | "
                f"Cleaned: {self.summary.cleaned_count} | "
                f"Failed: {self.summary.failed_count}"
            ),
            show_lines=True,
        )

        table.add_column("ID", style="dim", width=10)
        table.add_column("Host", style="cyan")
        table.add_column("Type", style="magenta")
        table.add_column("Path", style="white", max_width=40)
        table.add_column("Status", justify="center")
        table.add_column("Module", style="dim")

        _STATUS_STYLES = {
            str(CleanupStatus.PENDING): "[yellow]PENDING[/yellow]",
            str(CleanupStatus.CLEANED): "[green]CLEANED[/green]",
            str(CleanupStatus.FAILED): "[red]FAILED[/red]",
            str(CleanupStatus.SKIPPED): "[dim]SKIPPED[/dim]",
        }

        for tracked in self.artifacts:
            status_str = str(tracked.artifact.cleanup_status)
            status_display = _STATUS_STYLES.get(status_str, status_str)

            path = tracked.artifact.path
            if len(path) > 40:
                path = "..." + path[-37:]

            table.add_row(
                tracked.artifact_id[:8],
                tracked.host,
                str(tracked.artifact.artifact_type),
                path,
                status_display,
                tracked.module_name or "N/A",
            )

        return table

    # -- Summary helpers ----------------------------------------------------

    def format_summary(self) -> str:
        """Generate a one-line summary string.

        Returns
        -------
        str
            Compact summary suitable for status bars or log lines.
        """
        return (
            f"Artifacts: {self.summary.total} total, "
            f"{self.summary.pending_count} pending, "
            f"{self.summary.cleaned_count} cleaned, "
            f"{self.summary.failed_count} failed "
            f"({len(self.hosts)} hosts)"
        )

    def format_host_detail(self, host: str) -> str:
        """Generate a detailed artifact listing for a single host.

        Parameters
        ----------
        host:
            Target host IP or hostname.

        Returns
        -------
        str
            Formatted detail string for the specified host, or an
            empty string if the host is not found in the report.
        """
        # Find the host summary.
        host_summary: HostArtifactSummary | None = None
        for hs in self.hosts:
            if hs.host.lower() == host.lower():
                host_summary = hs
                break

        if host_summary is None:
            return f"No artifacts found for host: {host}"

        lines: list[str] = []
        lines.append(f"Host: {host_summary.host}")
        lines.append(
            f"  Total: {host_summary.total} | "
            f"Pending: {host_summary.pending} | "
            f"Cleaned: {host_summary.cleaned} | "
            f"Failed: {host_summary.failed} | "
            f"Skipped: {host_summary.skipped}"
        )
        lines.append(
            f"  Cleanup rate: {host_summary.clean_rate:.1f}%"
        )
        if host_summary.modules_involved:
            lines.append(
                f"  Modules: {', '.join(host_summary.modules_involved)}"
            )
        if host_summary.artifact_types:
            lines.append(
                f"  Artifact types: {', '.join(host_summary.artifact_types)}"
            )
        lines.append("")

        # List all artifacts for this host.
        host_artifacts = [
            a for a in self.artifacts
            if a.host.lower() == host.lower()
        ]

        if host_artifacts:
            lines.append("  Artifacts:")
            for tracked in host_artifacts:
                status = str(tracked.artifact.cleanup_status)
                lines.append(
                    f"    [{tracked.artifact_id[:8]}] "
                    f"{tracked.artifact.artifact_type}: "
                    f"{tracked.artifact.path} "
                    f"({status})"
                )
                if tracked.artifact.description:
                    lines.append(
                        f"      Description: {tracked.artifact.description}"
                    )
                if tracked.artifact.cleanup_command:
                    lines.append(
                        f"      Cleanup cmd: {tracked.artifact.cleanup_command}"
                    )
                if tracked.last_error:
                    lines.append(
                        f"      Last error:  {tracked.last_error}"
                    )

        return "\n".join(lines)

    # -- Serialisation ------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation of the report.

        Returns
        -------
        dict[str, Any]
            Complete report data.
        """
        return {
            "workspace": self.workspace,
            "generated_at": self.generated_at.isoformat(),
            "summary": self.summary.to_dict(),
            "hosts": [h.to_dict() for h in self.hosts],
            "artifacts": [a.to_dict() for a in self.artifacts],
        }


# ---------------------------------------------------------------------------
# ArtifactReporter
# ---------------------------------------------------------------------------


class ArtifactReporter:
    """Generates :class:`ArtifactReport` instances from an :class:`ArtifactRegistry`.

    The reporter aggregates data from the registry, computes per-host
    summaries, and produces a self-contained report object that can be
    exported to multiple formats.

    Examples
    --------
    ::

        reporter = ArtifactReporter()
        report = reporter.generate(registry)

        # Console output
        print(report.to_text())

        # File exports
        report.to_csv("/tmp/artifacts.csv")
        report.to_json("/tmp/report.json")

        # Rich table for terminal
        table = report.to_rich_table()
        if table:
            from rich.console import Console
            Console().print(table)
    """

    def generate(self, registry: ArtifactRegistry) -> ArtifactReport:
        """Generate a complete artifact report from the registry.

        Parameters
        ----------
        registry:
            The :class:`ArtifactRegistry` to report on.

        Returns
        -------
        ArtifactReport
            Complete report with summary, per-host details, and full
            artifact listing.
        """
        logger.info("Generating artifact report for workspace %r", registry.workspace)

        # Collect all artifacts.
        all_artifacts = list(registry)

        # Compute stats.
        stats = registry.get_stats()

        # Build per-host summaries.
        host_summaries = self._build_host_summaries(all_artifacts)

        report = ArtifactReport(
            summary=stats,
            artifacts=all_artifacts,
            hosts=host_summaries,
            generated_at=datetime.now(UTC),
            workspace=registry.workspace,
        )

        logger.info(
            "Report generated: %d artifacts across %d hosts",
            stats.total,
            len(host_summaries),
        )

        return report

    @staticmethod
    def _build_host_summaries(
        artifacts: list[TrackedArtifact],
    ) -> list[HostArtifactSummary]:
        """Build per-host summary objects from a list of tracked artifacts.

        Parameters
        ----------
        artifacts:
            All tracked artifacts to summarise.

        Returns
        -------
        list[HostArtifactSummary]
            Per-host summaries sorted by pending count descending.
        """
        host_data: dict[str, dict[str, Any]] = {}

        for tracked in artifacts:
            host = tracked.host
            if host not in host_data:
                host_data[host] = {
                    "total": 0,
                    "pending": 0,
                    "cleaned": 0,
                    "failed": 0,
                    "skipped": 0,
                    "modules": set(),
                    "types": set(),
                }

            data = host_data[host]
            data["total"] += 1

            status = CleanupStatus(tracked.artifact.cleanup_status)
            if status == CleanupStatus.PENDING:
                data["pending"] += 1
            elif status == CleanupStatus.CLEANED:
                data["cleaned"] += 1
            elif status == CleanupStatus.FAILED:
                data["failed"] += 1
            elif status == CleanupStatus.SKIPPED:
                data["skipped"] += 1

            if tracked.module_name:
                data["modules"].add(tracked.module_name)

            data["types"].add(str(tracked.artifact.artifact_type))

        summaries: list[HostArtifactSummary] = []
        for host, data in host_data.items():
            summaries.append(
                HostArtifactSummary(
                    host=host,
                    total=data["total"],
                    pending=data["pending"],
                    cleaned=data["cleaned"],
                    failed=data["failed"],
                    skipped=data["skipped"],
                    modules_involved=sorted(data["modules"]),
                    artifact_types=sorted(data["types"]),
                )
            )

        # Sort by pending count descending, then host ascending.
        summaries.sort(key=lambda s: (-s.pending, s.host))
        return summaries

    # -- Convenience methods ------------------------------------------------

    def generate_text(self, registry: ArtifactRegistry) -> str:
        """Generate and return a plain-text report in one call.

        Parameters
        ----------
        registry:
            The :class:`ArtifactRegistry` to report on.

        Returns
        -------
        str
            Plain-text formatted report.
        """
        return self.generate(registry).to_text()

    def generate_markdown(self, registry: ArtifactRegistry) -> str:
        """Generate and return a Markdown report in one call.

        Parameters
        ----------
        registry:
            The :class:`ArtifactRegistry` to report on.

        Returns
        -------
        str
            Markdown formatted report.
        """
        return self.generate(registry).to_markdown()

    def export_csv(
        self, registry: ArtifactRegistry, path: str | Path
    ) -> None:
        """Generate a report and export artifacts to CSV.

        Parameters
        ----------
        registry:
            The :class:`ArtifactRegistry` to report on.
        path:
            Filesystem path for the CSV output.
        """
        self.generate(registry).to_csv(path)

    def export_json(
        self, registry: ArtifactRegistry, path: str | Path
    ) -> None:
        """Generate a report and export to JSON.

        Parameters
        ----------
        registry:
            The :class:`ArtifactRegistry` to report on.
        path:
            Filesystem path for the JSON output.
        """
        self.generate(registry).to_json(path)
