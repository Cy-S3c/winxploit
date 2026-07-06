"""
winxploit.reporting - Engagement Reporting Engine (Phase 7 / M7.1)
===================================================================

Generates professional penetration test reports in multiple formats from
workspace data.

Components
----------
* **collector** -- :class:`ReportDataCollector` aggregates engagement data
  (hosts, services, sessions, credentials, findings, events, artifacts,
  attack paths, loot) into structured report sections.
* **html_report** -- :class:`HTMLReportGenerator` renders self-contained HTML
  reports with embedded dark-themed CSS via Jinja2 templates.
* **pdf_report** -- :class:`PDFReportGenerator` converts HTML reports to PDF
  using WeasyPrint with proper page layout, headers, and footers.
* **exporters** -- :class:`JSONExporter`, :class:`CSVExporter`, and
  :class:`MITRENavigatorExporter` for machine-readable data exports.
* **templates** -- :class:`TemplateManager` and :class:`ReportTemplate` for
  built-in and user-defined report templates, plus
  :class:`ExecutiveSummaryGenerator` for auto-generated executive summaries.
"""

from __future__ import annotations

from winxploit.reporting.collector import (
    ArtifactSummary,
    AttackPathSummary,
    CredentialSummary,
    EngagementStatistics,
    FindingSummary,
    HostSummary,
    ModuleRunSummary,
    ReportDataCollector,
    SessionSummary,
    TimelineEvent,
)
from winxploit.reporting.exporters import (
    CSVExporter,
    JSONExporter,
    MITRENavigatorExporter,
)
from winxploit.reporting.html_report import (
    HTMLReportGenerator,
    generate_html_report,
)
from winxploit.reporting.pdf_report import (
    PDFReportGenerator,
    generate_pdf_report,
)
from winxploit.reporting.templates import (
    ExecutiveSummaryGenerator,
    ReportTemplate,
    TemplateManager,
)

__all__: list[str] = [
    # Collector
    "ReportDataCollector",
    "HostSummary",
    "CredentialSummary",
    "SessionSummary",
    "TimelineEvent",
    "AttackPathSummary",
    "ArtifactSummary",
    "ModuleRunSummary",
    "FindingSummary",
    "EngagementStatistics",
    # HTML Report
    "HTMLReportGenerator",
    "generate_html_report",
    # PDF Report
    "PDFReportGenerator",
    "generate_pdf_report",
    # Exporters
    "JSONExporter",
    "CSVExporter",
    "MITRENavigatorExporter",
    # Templates
    "ReportTemplate",
    "TemplateManager",
    "ExecutiveSummaryGenerator",
]
