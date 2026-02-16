"""
winxploit.reporting.html_report - HTML Report Generator
========================================================

Generates self-contained HTML engagement reports with embedded CSS.  Uses
Jinja2 for template rendering with inline string templates (no external
template files required).

The :class:`HTMLReportGenerator` produces a single ``.html`` file that
includes:

* Executive summary (auto-generated from engagement statistics)
* Scope & methodology
* Findings per host and technique, with severity badges
* Credential summary table
* Chronological event timeline
* Attack path mapping
* MITRE ATT&CK technique coverage
* Remediation recommendations
* Professional dark-themed CSS (embedded)
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from jinja2 import BaseLoader, Environment, TemplateSyntaxError

from winxploit.reporting.templates import (
    ExecutiveSummaryGenerator,
    ReportTemplate,
    TemplateManager,
)

logger = logging.getLogger("winxploit.reporting.html_report")


# ---------------------------------------------------------------------------
# HTMLReportGenerator
# ---------------------------------------------------------------------------


class HTMLReportGenerator:
    """Generates self-contained HTML reports from collected engagement data.

    The generator renders a Jinja2 template with embedded CSS, producing a
    single HTML file with no external dependencies.

    Args:
        template_manager: Optional :class:`TemplateManager` instance.  If not
                          provided, a default manager with built-in templates
                          is created.
        template_name:    Name of the template to use.  Defaults to
                          ``"default"``.
    """

    def __init__(
        self,
        *,
        template_manager: TemplateManager | None = None,
        template_name: str = "default",
    ) -> None:
        self._template_manager: TemplateManager = template_manager or TemplateManager()
        self._template_name: str = template_name
        self._summary_generator: ExecutiveSummaryGenerator = ExecutiveSummaryGenerator()

        # Jinja2 environment with string loader
        self._jinja_env: Environment = Environment(
            loader=BaseLoader(),
            autoescape=True,
            trim_blocks=True,
            lstrip_blocks=True,
        )

    # -- Public API ----------------------------------------------------------

    def generate(self, data: dict[str, Any], output_path: str) -> str:
        """Generate an HTML report and write it to disk.

        Args:
            data:        The report data dict as returned by
                         :meth:`ReportDataCollector.collect_all`.
            output_path: Filesystem path for the output ``.html`` file.

        Returns:
            The absolute path to the generated report file.

        Raises:
            ValueError: If the template cannot be found or rendered.
            OSError: If the output file cannot be written.
        """
        logger.info("Generating HTML report to %s", output_path)

        # Resolve template
        template_obj: ReportTemplate = self._template_manager.get_template(
            self._template_name
        )

        # Generate executive summary
        executive_summary: str = self._summary_generator.generate(data)

        # Build the rendering context
        context: dict[str, Any] = self._build_context(data, template_obj, executive_summary)

        # Render the template
        html_content: str = self._render_template(template_obj.template_string, context)

        # Write output
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_content, encoding="utf-8")

        logger.info(
            "HTML report generated: %s (%d bytes)",
            out.resolve(),
            len(html_content),
        )
        return str(out.resolve())

    def render_to_string(self, data: dict[str, Any]) -> str:
        """Render an HTML report and return it as a string.

        This is useful for the PDF generator which needs the HTML content
        without writing to disk first.

        Args:
            data: The report data dict.

        Returns:
            The rendered HTML string.
        """
        template_obj = self._template_manager.get_template(self._template_name)
        executive_summary = self._summary_generator.generate(data)
        context = self._build_context(data, template_obj, executive_summary)
        return self._render_template(template_obj.template_string, context)

    # -- Context building ----------------------------------------------------

    def _build_context(
        self,
        data: dict[str, Any],
        template: ReportTemplate,
        executive_summary: str,
    ) -> dict[str, Any]:
        """Assemble the Jinja2 template rendering context.

        The context merges report data with CSS, executive summary, and
        any additional template metadata.
        """
        context: dict[str, Any] = {
            "css": template.css_string,
            "executive_summary": executive_summary,
            "metadata": data.get("metadata", {}),
            "statistics": data.get("statistics", {}),
            "hosts": data.get("hosts", []),
            "credentials": data.get("credentials", []),
            "sessions": data.get("sessions", []),
            "module_runs": data.get("module_runs", []),
            "findings": self._sort_findings(data.get("findings", [])),
            "timeline": data.get("timeline", []),
            "attack_paths": data.get("attack_paths", []),
            "artifacts": data.get("artifacts", []),
            "loot": data.get("loot", []),
            "mitre_techniques": data.get("statistics", {}).get(
                "mitre_techniques_used", []
            ),
        }
        return context

    def _sort_findings(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Sort findings by severity (critical first, then high, etc.).

        Args:
            findings: List of finding dicts.

        Returns:
            Sorted list with critical findings first.
        """
        severity_order: dict[str, int] = {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
            "info": 4,
            "informational": 4,
        }

        def _sort_key(f: dict[str, Any]) -> tuple[int, str]:
            sev = f.get("severity", "info").lower()
            return (severity_order.get(sev, 5), f.get("title", ""))

        return sorted(findings, key=_sort_key)

    # -- Template rendering --------------------------------------------------

    def _render_template(
        self, template_string: str, context: dict[str, Any]
    ) -> str:
        """Render a Jinja2 template string with the given context.

        The ``executive_summary`` variable is marked safe since it contains
        pre-built HTML fragments.

        Args:
            template_string: The Jinja2 template source.
            context:         The rendering context dict.

        Returns:
            The rendered HTML string.

        Raises:
            ValueError: If the template contains syntax errors.
        """
        try:
            template = self._jinja_env.from_string(template_string)
        except TemplateSyntaxError as exc:
            raise ValueError(
                f"Template syntax error at line {exc.lineno}: {exc.message}"
            ) from exc

        # Mark executive summary as safe HTML
        from markupsafe import Markup

        context["executive_summary"] = Markup(context.get("executive_summary", ""))

        return template.render(**context)

    # -- Utility methods -----------------------------------------------------

    def get_available_templates(self) -> list[dict[str, str]]:
        """List all available report templates.

        Returns:
            A list of dicts with ``name`` and ``description`` keys.
        """
        return self._template_manager.list_templates()

    def set_template(self, name: str) -> None:
        """Switch to a different template by name.

        Args:
            name: The template name.

        Raises:
            KeyError: If the template is not found.
        """
        # Validate the template exists
        self._template_manager.get_template(name)
        self._template_name = name
        logger.info("Switched to template: %s", name)

    @property
    def template_name(self) -> str:
        """The currently selected template name."""
        return self._template_name


# ---------------------------------------------------------------------------
# Standalone helper
# ---------------------------------------------------------------------------


def generate_html_report(
    data: dict[str, Any],
    output_path: str,
    *,
    template_name: str = "default",
) -> str:
    """Convenience function to generate an HTML report in one call.

    Args:
        data:          The report data dict.
        output_path:   Output file path.
        template_name: Template to use.

    Returns:
        The absolute path to the generated file.
    """
    generator = HTMLReportGenerator(template_name=template_name)
    return generator.generate(data, output_path)
