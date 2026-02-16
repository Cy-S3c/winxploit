"""
winxploit.attack_path.chain_report - Chain Execution Report Generator
=====================================================================

Provides :class:`ChainReport` which transforms a :class:`ChainResult` into
a comprehensive, human-readable execution report in multiple output formats
(plain text, Markdown, structured dictionary).

The report includes:

* **Summary** -- total attempts, success/failure, winning technique, time.
* **Timeline** -- chronological list of attempts with per-module timing.
* **Failure analysis** -- categorised failures with counts and advice.
* **OPSEC impact** -- aggregate artifacts created and detection events.
* **Recommendations** -- suggested next steps based on results.

Usage::

    from winxploit.attack_path.chain_report import ChainReport

    report = ChainReport()
    report.generate(chain_result)
    print(report.to_text())           # Console output
    data = report.to_dict()           # Database storage
    md   = report.to_markdown()       # Export

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from winxploit.attack_path.failure_analyzer import (
    FailureAnalyzer,
    FailureSummaryEntry,
)
from winxploit.attack_path.fallback_chain import ChainResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Report section data classes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ReportSummary:
    """High-level summary of the chain execution.

    Attributes
    ----------
    total_entries:
        Total number of entries in the chain.
    entries_attempted:
        Number of entries that were executed.
    entries_skipped:
        Number of entries that were skipped.
    success:
        Whether the chain produced a successful escalation.
    successful_module:
        Name of the winning module, or empty string.
    total_duration_ms:
        Wall-clock duration of the entire chain.
    chain_state:
        Final chain state (completed, cancelled, paused).
    generated_at:
        UTC timestamp when the report was generated.
    """

    total_entries: int = 0
    entries_attempted: int = 0
    entries_skipped: int = 0
    success: bool = False
    successful_module: str = ""
    total_duration_ms: float = 0.0
    chain_state: str = ""
    generated_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "total_entries": self.total_entries,
            "entries_attempted": self.entries_attempted,
            "entries_skipped": self.entries_skipped,
            "success": self.success,
            "successful_module": self.successful_module,
            "total_duration_ms": self.total_duration_ms,
            "chain_state": self.chain_state,
            "generated_at": self.generated_at.isoformat(),
        }


@dataclass(slots=True)
class TimelineEntry:
    """A single entry in the execution timeline.

    Attributes
    ----------
    position:
        Zero-based position in the chain.
    module_name:
        Name of the module.
    status:
        One of ``"success"``, ``"failed"``, ``"skipped"``.
    duration_ms:
        Duration of this attempt in milliseconds.
    detail:
        Human-readable description of what happened.
    timestamp:
        UTC time when this attempt started.
    """

    position: int = 0
    module_name: str = ""
    status: str = ""
    duration_ms: float = 0.0
    detail: str = ""
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "position": self.position,
            "module_name": self.module_name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass(slots=True)
class OpsecImpact:
    """Aggregate OPSEC impact across all chain attempts.

    Attributes
    ----------
    total_artifacts:
        Total number of artifacts created on the target.
    artifact_details:
        List of ``(type, path, action)`` tuples for each artifact.
    modules_with_artifacts:
        Names of modules that left artifacts.
    detection_risk:
        Qualitative assessment: ``"none"``, ``"low"``, ``"medium"``,
        ``"high"``, ``"critical"``.
    notes:
        Additional OPSEC observations.
    """

    total_artifacts: int = 0
    artifact_details: list[dict[str, str]] = field(default_factory=list)
    modules_with_artifacts: list[str] = field(default_factory=list)
    detection_risk: str = "none"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "total_artifacts": self.total_artifacts,
            "artifact_details": self.artifact_details,
            "modules_with_artifacts": self.modules_with_artifacts,
            "detection_risk": self.detection_risk,
            "notes": self.notes,
        }


@dataclass(slots=True)
class Recommendation:
    """A single recommended next step.

    Attributes
    ----------
    priority:
        Priority level: ``"high"``, ``"medium"``, ``"low"``.
    text:
        The recommendation text.
    source:
        What generated this recommendation (e.g. ``"failure_analysis"``,
        ``"opsec_review"``).
    """

    priority: str = "medium"
    text: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "priority": self.priority,
            "text": self.text,
            "source": self.source,
        }


# ---------------------------------------------------------------------------
# ChainReport
# ---------------------------------------------------------------------------


class ChainReport:
    """Generates comprehensive execution reports from chain results.

    The report is built lazily via :meth:`generate` and then rendered to
    the desired output format via :meth:`to_text`, :meth:`to_dict`, or
    :meth:`to_markdown`.

    Parameters
    ----------
    failure_analyzer:
        An optional :class:`FailureAnalyzer` instance.  When ``None``, a
        new default instance is created for failure categorisation.
    """

    def __init__(
        self,
        *,
        failure_analyzer: FailureAnalyzer | None = None,
    ) -> None:
        self._analyzer: FailureAnalyzer = failure_analyzer or FailureAnalyzer()
        self._chain_result: ChainResult | None = None
        self._summary: ReportSummary | None = None
        self._timeline: list[TimelineEntry] = []
        self._failure_entries: list[FailureSummaryEntry] = []
        self._opsec_impact: OpsecImpact | None = None
        self._recommendations: list[Recommendation] = []
        self._generated: bool = False

    # ------------------------------------------------------------------
    # Report generation
    # ------------------------------------------------------------------

    def generate(self, chain_result: ChainResult) -> None:
        """Generate all report sections from a chain result.

        This method populates the internal report structures which can
        then be rendered via :meth:`to_text`, :meth:`to_dict`, or
        :meth:`to_markdown`.

        Parameters
        ----------
        chain_result:
            The :class:`ChainResult` from a chain execution.
        """
        self._chain_result = chain_result
        self._summary = self._build_summary(chain_result)
        self._timeline = self._build_timeline(chain_result)
        self._failure_entries = self._build_failure_analysis(chain_result)
        self._opsec_impact = self._build_opsec_impact(chain_result)
        self._recommendations = self._build_recommendations(chain_result)
        self._generated = True

        logger.debug(
            "Chain report generated: success=%s, attempts=%d, "
            "failures=%d categories, recommendations=%d",
            chain_result.success,
            chain_result.entries_attempted,
            len(self._failure_entries),
            len(self._recommendations),
        )

    # ------------------------------------------------------------------
    # Output: plain text
    # ------------------------------------------------------------------

    def to_text(self) -> str:
        """Render the report as plain text suitable for console output.

        Returns
        -------
        str
            The full report as a plain-text string.

        Raises
        ------
        RuntimeError
            If :meth:`generate` has not been called yet.
        """
        self._ensure_generated()

        sections: list[str] = []
        width = 72

        # ---- Title ----
        sections.append("=" * width)
        sections.append("  FALLBACK CHAIN EXECUTION REPORT")
        sections.append("=" * width)
        sections.append("")

        # ---- Summary ----
        sections.append(self._text_summary())
        sections.append("")

        # ---- Timeline ----
        sections.append(self._text_timeline())
        sections.append("")

        # ---- Failure Analysis ----
        if self._failure_entries:
            sections.append(self._text_failure_analysis())
            sections.append("")

        # ---- OPSEC Impact ----
        sections.append(self._text_opsec_impact())
        sections.append("")

        # ---- Recommendations ----
        if self._recommendations:
            sections.append(self._text_recommendations())
            sections.append("")

        sections.append("=" * width)
        return "\n".join(sections)

    # ------------------------------------------------------------------
    # Output: structured dictionary
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Render the report as a structured dictionary for database storage.

        Returns
        -------
        dict[str, Any]
            A JSON-serialisable dictionary containing all report sections.

        Raises
        ------
        RuntimeError
            If :meth:`generate` has not been called yet.
        """
        self._ensure_generated()

        return {
            "summary": self._summary.to_dict() if self._summary else {},
            "timeline": [t.to_dict() for t in self._timeline],
            "failure_analysis": [f.to_dict() for f in self._failure_entries],
            "opsec_impact": self._opsec_impact.to_dict()
            if self._opsec_impact
            else {},
            "recommendations": [r.to_dict() for r in self._recommendations],
            "raw_result": self._chain_result.to_dict()
            if self._chain_result
            else {},
        }

    # ------------------------------------------------------------------
    # Output: Markdown
    # ------------------------------------------------------------------

    def to_markdown(self) -> str:
        """Render the report as Markdown suitable for export or documentation.

        Returns
        -------
        str
            The full report in Markdown format.

        Raises
        ------
        RuntimeError
            If :meth:`generate` has not been called yet.
        """
        self._ensure_generated()

        sections: list[str] = []

        # ---- Title ----
        sections.append("# Fallback Chain Execution Report")
        sections.append("")

        # ---- Summary ----
        sections.append(self._markdown_summary())
        sections.append("")

        # ---- Timeline ----
        sections.append(self._markdown_timeline())
        sections.append("")

        # ---- Failure Analysis ----
        if self._failure_entries:
            sections.append(self._markdown_failure_analysis())
            sections.append("")

        # ---- OPSEC Impact ----
        sections.append(self._markdown_opsec_impact())
        sections.append("")

        # ---- Recommendations ----
        if self._recommendations:
            sections.append(self._markdown_recommendations())
            sections.append("")

        return "\n".join(sections)

    # ------------------------------------------------------------------
    # Rich console output
    # ------------------------------------------------------------------

    def print_rich(self) -> None:
        """Print the report to the console using Rich formatting.

        Requires the ``rich`` library.  Falls back to plain text output
        if ``rich`` is not available.
        """
        self._ensure_generated()

        try:
            from rich.console import Console
            from rich.panel import Panel
            from rich.table import Table
            from rich.text import Text
        except ImportError:
            print(self.to_text())
            return

        console = Console()

        # ---- Title panel ----
        outcome = "[bold green]SUCCESS[/]" if self._summary.success else "[bold red]FAILED[/]"
        title_text = f"Fallback Chain Execution Report  --  {outcome}"
        console.print()
        console.print(Panel(title_text, style="bold", expand=False))
        console.print()

        # ---- Summary table ----
        summary_table = Table(
            title="Summary",
            show_lines=False,
            expand=False,
            title_style="bold cyan",
        )
        summary_table.add_column("Metric", style="bold", min_width=20)
        summary_table.add_column("Value", min_width=30)

        s = self._summary
        summary_table.add_row("Total Entries", str(s.total_entries))
        summary_table.add_row("Attempted", str(s.entries_attempted))
        summary_table.add_row("Skipped", str(s.entries_skipped))

        status_text = Text(
            "SUCCESS" if s.success else "FAILED",
            style="bold green" if s.success else "bold red",
        )
        summary_table.add_row("Result", status_text)

        if s.successful_module:
            summary_table.add_row(
                "Winning Module",
                Text(s.successful_module, style="bold green"),
            )

        summary_table.add_row(
            "Total Duration", f"{s.total_duration_ms:.0f}ms"
        )
        summary_table.add_row("Chain State", s.chain_state)
        console.print(summary_table)
        console.print()

        # ---- Timeline table ----
        if self._timeline:
            tl_table = Table(
                title="Execution Timeline",
                show_lines=False,
                expand=False,
                title_style="bold cyan",
            )
            tl_table.add_column("#", justify="right", style="dim", min_width=3)
            tl_table.add_column("Module", min_width=30)
            tl_table.add_column("Status", min_width=10)
            tl_table.add_column("Duration", justify="right", min_width=10)
            tl_table.add_column("Detail", min_width=30)

            for entry in self._timeline:
                status_style = {
                    "success": "bold green",
                    "failed": "red",
                    "skipped": "dim yellow",
                }.get(entry.status, "")
                tl_table.add_row(
                    str(entry.position),
                    entry.module_name,
                    Text(entry.status.upper(), style=status_style),
                    f"{entry.duration_ms:.0f}ms",
                    entry.detail[:60],
                )

            console.print(tl_table)
            console.print()

        # ---- Failure Analysis table ----
        if self._failure_entries:
            fa_table = Table(
                title="Failure Analysis",
                show_lines=False,
                expand=False,
                title_style="bold cyan",
            )
            fa_table.add_column("Category", style="bold", min_width=20)
            fa_table.add_column("Count", justify="right", min_width=6)
            fa_table.add_column("Modules", min_width=30)

            for fe in self._failure_entries:
                fa_table.add_row(
                    fe.category.value.replace("_", " ").title(),
                    str(fe.count),
                    ", ".join(fe.module_names[:3])
                    + ("..." if len(fe.module_names) > 3 else ""),
                )

            console.print(fa_table)
            console.print()

        # ---- OPSEC Impact ----
        if self._opsec_impact:
            oi = self._opsec_impact
            risk_style = {
                "none": "green",
                "low": "green",
                "medium": "yellow",
                "high": "red",
                "critical": "bold red",
            }.get(oi.detection_risk, "dim")

            opsec_lines: list[str] = [
                f"Artifacts created: {oi.total_artifacts}",
                f"Detection risk: [{risk_style}]{oi.detection_risk.upper()}[/{risk_style}]",
            ]
            if oi.modules_with_artifacts:
                opsec_lines.append(
                    f"Modules with artifacts: {', '.join(oi.modules_with_artifacts)}"
                )
            for note in oi.notes:
                opsec_lines.append(f"  - {note}")

            console.print(
                Panel(
                    "\n".join(opsec_lines),
                    title="OPSEC Impact",
                    border_style="yellow",
                    expand=False,
                    padding=(1, 2),
                )
            )
            console.print()

        # ---- Recommendations ----
        if self._recommendations:
            rec_lines: list[str] = []
            for rec in self._recommendations:
                prio_style = {
                    "high": "bold red",
                    "medium": "yellow",
                    "low": "dim",
                }.get(rec.priority, "")
                rec_lines.append(
                    f"[{prio_style}][{rec.priority.upper()}][/{prio_style}] "
                    f"{rec.text}"
                )

            console.print(
                Panel(
                    "\n".join(rec_lines),
                    title="Recommendations",
                    border_style="cyan",
                    expand=False,
                    padding=(1, 2),
                )
            )
            console.print()

    # ------------------------------------------------------------------
    # Internal: build report sections
    # ------------------------------------------------------------------

    def _build_summary(self, result: ChainResult) -> ReportSummary:
        """Build the summary section from a chain result."""
        return ReportSummary(
            total_entries=result.entries_total,
            entries_attempted=result.entries_attempted,
            entries_skipped=result.entries_skipped,
            success=result.success,
            successful_module=result.successful_module,
            total_duration_ms=result.total_duration_ms,
            chain_state=result.chain_state,
        )

    def _build_timeline(self, result: ChainResult) -> list[TimelineEntry]:
        """Build the timeline section from chain attempts."""
        timeline: list[TimelineEntry] = []
        for idx, attempt in enumerate(result.attempts):
            if attempt.skipped:
                status = "skipped"
                detail = attempt.skip_reason or "Skipped"
            elif attempt.succeeded:
                status = "success"
                detail = "Module executed successfully"
                if attempt.run_result and attempt.run_result.output:
                    # Extract first meaningful line of output.
                    for line in attempt.run_result.output.splitlines():
                        stripped = line.strip()
                        if stripped and not stripped.startswith("[*]"):
                            detail = stripped[:80]
                            break
            else:
                status = "failed"
                detail = attempt.failure_reason or "Unknown failure"

            timeline.append(
                TimelineEntry(
                    position=idx,
                    module_name=attempt.module_name,
                    status=status,
                    duration_ms=attempt.duration_ms,
                    detail=detail[:120],
                    timestamp=attempt.timestamp,
                )
            )

        return timeline

    def _build_failure_analysis(
        self, result: ChainResult
    ) -> list[FailureSummaryEntry]:
        """Build the failure analysis section using the FailureAnalyzer."""
        failed_attempts = [
            a for a in result.attempts
            if not a.succeeded and not a.skipped
        ]
        if not failed_attempts:
            return []

        return self._analyzer.failure_summary(failed_attempts)

    def _build_opsec_impact(self, result: ChainResult) -> OpsecImpact:
        """Build the OPSEC impact section by aggregating artifacts."""
        impact = OpsecImpact()

        for attempt in result.attempts:
            if attempt.run_result is None:
                continue
            artifacts = attempt.run_result.artifacts_created
            if artifacts:
                impact.total_artifacts += len(artifacts)
                if attempt.module_name not in impact.modules_with_artifacts:
                    impact.modules_with_artifacts.append(attempt.module_name)
                for art in artifacts:
                    impact.artifact_details.append(
                        {
                            "type": str(art.artifact_type),
                            "path": art.path,
                            "action": str(art.action),
                            "module": attempt.module_name,
                        }
                    )

        # Assess detection risk based on artifact count.
        if impact.total_artifacts == 0:
            impact.detection_risk = "none"
            impact.notes.append("No artifacts were left on the target.")
        elif impact.total_artifacts <= 2:
            impact.detection_risk = "low"
            impact.notes.append(
                f"{impact.total_artifacts} artifact(s) created. "
                "Consider cleanup if persistence is not needed."
            )
        elif impact.total_artifacts <= 5:
            impact.detection_risk = "medium"
            impact.notes.append(
                f"{impact.total_artifacts} artifacts created. "
                "Cleanup is recommended to reduce forensic footprint."
            )
        elif impact.total_artifacts <= 10:
            impact.detection_risk = "high"
            impact.notes.append(
                f"{impact.total_artifacts} artifacts created. "
                "Significant forensic footprint -- immediate cleanup "
                "is strongly recommended."
            )
        else:
            impact.detection_risk = "critical"
            impact.notes.append(
                f"{impact.total_artifacts} artifacts created. "
                "Excessive artifact generation -- high risk of detection. "
                "Run cleanup modules immediately."
            )

        # Check if multiple modules attempted (more noise).
        if result.entries_attempted > 3:
            impact.notes.append(
                f"{result.entries_attempted} modules were attempted. "
                "Multiple escalation attempts increase the detection surface."
            )

        return impact

    def _build_recommendations(
        self, result: ChainResult
    ) -> list[Recommendation]:
        """Build recommendations based on the overall chain outcome."""
        recs: list[Recommendation] = []

        if result.success:
            recs.append(
                Recommendation(
                    priority="high",
                    text=(
                        f"Escalation succeeded via '{result.successful_module}'. "
                        "Verify elevated access and begin post-exploitation."
                    ),
                    source="chain_result",
                )
            )
            # Cleanup recommendation
            artifacts_count = sum(
                len(a.run_result.artifacts_created)
                for a in result.attempts
                if a.run_result is not None
            )
            if artifacts_count > 0:
                recs.append(
                    Recommendation(
                        priority="medium",
                        text=(
                            f"Run cleanup on {artifacts_count} artifact(s) "
                            "left on the target to reduce forensic evidence."
                        ),
                        source="opsec_review",
                    )
                )
        else:
            # Chain failed entirely.
            recs.append(
                Recommendation(
                    priority="high",
                    text=(
                        "All escalation techniques failed. Review the failure "
                        "analysis section and consider alternative attack "
                        "vectors or manual escalation."
                    ),
                    source="chain_result",
                )
            )

        # Add failure-category-specific recommendations.
        for fe in self._failure_entries:
            if fe.count > 0:
                recs.append(
                    Recommendation(
                        priority="medium" if fe.count < 3 else "high",
                        text=fe.recommendation,
                        source="failure_analysis",
                    )
                )

        # Skipped modules recommendation.
        if result.entries_skipped > 0:
            recs.append(
                Recommendation(
                    priority="low",
                    text=(
                        f"{result.entries_skipped} module(s) were skipped by "
                        "the failure analyser. If conditions change (e.g. "
                        "AV is disabled), re-run the chain to attempt skipped "
                        "techniques."
                    ),
                    source="chain_result",
                )
            )

        return recs

    # ------------------------------------------------------------------
    # Internal: plain text rendering
    # ------------------------------------------------------------------

    def _text_summary(self) -> str:
        """Render the summary section as plain text."""
        s = self._summary
        outcome = "SUCCESS" if s.success else "FAILED"
        lines = [
            "--- Summary ---",
            f"  Result:           {outcome}",
            f"  Total Entries:    {s.total_entries}",
            f"  Attempted:        {s.entries_attempted}",
            f"  Skipped:          {s.entries_skipped}",
            f"  Total Duration:   {s.total_duration_ms:.0f}ms",
            f"  Chain State:      {s.chain_state}",
        ]
        if s.successful_module:
            lines.append(f"  Winning Module:   {s.successful_module}")
        lines.append(f"  Report Generated: {s.generated_at.isoformat()}")
        return "\n".join(lines)

    def _text_timeline(self) -> str:
        """Render the timeline section as plain text."""
        lines = ["--- Execution Timeline ---"]
        if not self._timeline:
            lines.append("  (no entries)")
            return "\n".join(lines)

        header = f"  {'#':<4} {'Module':<35} {'Status':<10} {'Duration':<10} Detail"
        lines.append(header)
        lines.append("  " + "-" * (len(header) - 2))

        for entry in self._timeline:
            status_marker = {
                "success": "[+]",
                "failed": "[-]",
                "skipped": "[~]",
            }.get(entry.status, "[?]")
            lines.append(
                f"  {entry.position:<4} {entry.module_name:<35} "
                f"{status_marker:<10} {entry.duration_ms:>7.0f}ms  "
                f"{entry.detail[:50]}"
            )

        return "\n".join(lines)

    def _text_failure_analysis(self) -> str:
        """Render the failure analysis section as plain text."""
        lines = ["--- Failure Analysis ---"]
        for fe in self._failure_entries:
            category_label = fe.category.value.replace("_", " ").title()
            lines.append(
                f"  [{category_label}] x{fe.count}: "
                f"{', '.join(fe.module_names[:5])}"
            )
            if fe.recommendation:
                # Wrap recommendation to 68 chars, indented.
                words = fe.recommendation.split()
                current_line = "    > "
                for word in words:
                    if len(current_line) + len(word) + 1 > 70:
                        lines.append(current_line)
                        current_line = "      "
                    current_line += word + " "
                if current_line.strip():
                    lines.append(current_line.rstrip())
            lines.append("")
        return "\n".join(lines)

    def _text_opsec_impact(self) -> str:
        """Render the OPSEC impact section as plain text."""
        oi = self._opsec_impact
        lines = [
            "--- OPSEC Impact ---",
            f"  Artifacts Created: {oi.total_artifacts}",
            f"  Detection Risk:    {oi.detection_risk.upper()}",
        ]
        if oi.modules_with_artifacts:
            lines.append(
                f"  Modules w/ Artifacts: {', '.join(oi.modules_with_artifacts)}"
            )
        for detail in oi.artifact_details[:10]:
            lines.append(
                f"    - [{detail['type']}] {detail['path']} "
                f"({detail['action']})"
            )
        if len(oi.artifact_details) > 10:
            lines.append(
                f"    ... and {len(oi.artifact_details) - 10} more"
            )
        for note in oi.notes:
            lines.append(f"  * {note}")
        return "\n".join(lines)

    def _text_recommendations(self) -> str:
        """Render the recommendations section as plain text."""
        lines = ["--- Recommendations ---"]
        for rec in self._recommendations:
            prio = rec.priority.upper()
            # Wrap text to ~68 chars.
            words = rec.text.split()
            first_line = f"  [{prio}] "
            current_line = first_line
            rec_lines: list[str] = []
            for word in words:
                if len(current_line) + len(word) + 1 > 70:
                    rec_lines.append(current_line)
                    current_line = "         "
                current_line += word + " "
            if current_line.strip():
                rec_lines.append(current_line.rstrip())
            lines.extend(rec_lines)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Internal: Markdown rendering
    # ------------------------------------------------------------------

    def _markdown_summary(self) -> str:
        """Render the summary section as Markdown."""
        s = self._summary
        outcome = "SUCCESS" if s.success else "FAILED"
        lines = [
            "## Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Result | **{outcome}** |",
            f"| Total Entries | {s.total_entries} |",
            f"| Attempted | {s.entries_attempted} |",
            f"| Skipped | {s.entries_skipped} |",
            f"| Total Duration | {s.total_duration_ms:.0f}ms |",
            f"| Chain State | {s.chain_state} |",
        ]
        if s.successful_module:
            lines.append(
                f"| Winning Module | `{s.successful_module}` |"
            )
        lines.append(
            f"| Report Generated | {s.generated_at.isoformat()} |"
        )
        return "\n".join(lines)

    def _markdown_timeline(self) -> str:
        """Render the timeline section as Markdown."""
        lines = [
            "## Execution Timeline",
            "",
            "| # | Module | Status | Duration | Detail |",
            "|---|--------|--------|----------|--------|",
        ]
        for entry in self._timeline:
            status_icon = {
                "success": "**SUCCESS**",
                "failed": "FAILED",
                "skipped": "_skipped_",
            }.get(entry.status, entry.status)
            # Escape pipes in detail text.
            detail = entry.detail.replace("|", "\\|")[:60]
            lines.append(
                f"| {entry.position} | `{entry.module_name}` | "
                f"{status_icon} | {entry.duration_ms:.0f}ms | "
                f"{detail} |"
            )
        return "\n".join(lines)

    def _markdown_failure_analysis(self) -> str:
        """Render the failure analysis section as Markdown."""
        lines = [
            "## Failure Analysis",
            "",
        ]
        for fe in self._failure_entries:
            category_label = fe.category.value.replace("_", " ").title()
            modules_str = ", ".join(f"`{m}`" for m in fe.module_names[:5])
            if len(fe.module_names) > 5:
                modules_str += f" (+{len(fe.module_names) - 5} more)"
            lines.append(
                f"### {category_label} (x{fe.count})"
            )
            lines.append("")
            lines.append(f"**Modules:** {modules_str}")
            lines.append("")
            if fe.recommendation:
                lines.append(f"> {fe.recommendation}")
                lines.append("")
        return "\n".join(lines)

    def _markdown_opsec_impact(self) -> str:
        """Render the OPSEC impact section as Markdown."""
        oi = self._opsec_impact
        lines = [
            "## OPSEC Impact",
            "",
            f"- **Artifacts Created:** {oi.total_artifacts}",
            f"- **Detection Risk:** {oi.detection_risk.upper()}",
        ]
        if oi.modules_with_artifacts:
            modules_str = ", ".join(f"`{m}`" for m in oi.modules_with_artifacts)
            lines.append(f"- **Modules with Artifacts:** {modules_str}")
        lines.append("")

        if oi.artifact_details:
            lines.append("| Type | Path | Action |")
            lines.append("|------|------|--------|")
            for detail in oi.artifact_details[:10]:
                path = detail["path"].replace("|", "\\|")
                lines.append(
                    f"| {detail['type']} | `{path}` | {detail['action']} |"
                )
            if len(oi.artifact_details) > 10:
                lines.append(
                    f"| ... | +{len(oi.artifact_details) - 10} more | ... |"
                )
            lines.append("")

        for note in oi.notes:
            lines.append(f"- {note}")

        return "\n".join(lines)

    def _markdown_recommendations(self) -> str:
        """Render the recommendations section as Markdown."""
        lines = [
            "## Recommendations",
            "",
        ]
        for rec in self._recommendations:
            prio_badge = {
                "high": "**[HIGH]**",
                "medium": "[MEDIUM]",
                "low": "[LOW]",
            }.get(rec.priority, rec.priority)
            lines.append(f"- {prio_badge} {rec.text}")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Internal: guard
    # ------------------------------------------------------------------

    def _ensure_generated(self) -> None:
        """Raise if :meth:`generate` has not been called."""
        if not self._generated:
            raise RuntimeError(
                "Report has not been generated yet. "
                "Call generate(chain_result) first."
            )
