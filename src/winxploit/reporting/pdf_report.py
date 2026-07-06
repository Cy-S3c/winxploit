"""
winxploit.reporting.pdf_report - PDF Report Generator
======================================================

Converts HTML reports to PDF using WeasyPrint.  Handles page breaks,
headers, footers, cover page, and table of contents through CSS ``@page``
rules and WeasyPrint's layout engine.

The :class:`PDFReportGenerator` first renders the HTML report (via
:class:`HTMLReportGenerator`) and then converts it to PDF.

.. note::

    WeasyPrint is an optional dependency.  If it is not installed, a
    helpful error message is raised directing the user to install it.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from winxploit.reporting.html_report import HTMLReportGenerator
from winxploit.reporting.templates import TemplateManager

logger = logging.getLogger("winxploit.reporting.pdf_report")


# ---------------------------------------------------------------------------
# PDF-specific CSS overlay
# ---------------------------------------------------------------------------

_PDF_CSS_OVERLAY: str = """\
/* PDF-specific overrides applied on top of the base report CSS */

@page {
    size: A4;
    margin: 2cm 1.5cm;

    @top-center {
        content: "Winxploit Engagement Report - Confidential";
        font-size: 8pt;
        color: #6e7681;
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    }

    @bottom-left {
        content: "Hackchive Labs";
        font-size: 7pt;
        color: #6e7681;
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    }

    @bottom-right {
        content: "Page " counter(page) " of " counter(pages);
        font-size: 7pt;
        color: #6e7681;
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    }
}

@page :first {
    margin-top: 0;
    @top-center { content: none; }
    @bottom-left { content: none; }
    @bottom-right { content: none; }
}

/* Force page breaks for major sections */
.cover-page {
    page-break-after: always;
    padding: 6cm 2cm 2cm;
}

.toc {
    page-break-after: always;
}

.section {
    page-break-before: auto;
    page-break-inside: avoid;
}

.section h2 {
    page-break-after: avoid;
}

/* Avoid breaking tables across pages where possible */
table {
    page-break-inside: avoid;
}

tr {
    page-break-inside: avoid;
}

/* Avoid breaking cards across pages */
.card {
    page-break-inside: avoid;
}

.finding-card {
    page-break-inside: avoid;
}

/* Ensure timeline events stay together */
.timeline-event {
    page-break-inside: avoid;
}

/* Print-friendly adjustments for PDF */
body {
    font-size: 10pt;
    line-height: 1.4;
}

.report-container {
    max-width: none;
    padding: 0;
}

/* Adjust stat cards for PDF layout */
.stats-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
}

.stat-card {
    flex: 1 1 120px;
    min-width: 120px;
    padding: 0.75rem;
}

.stat-card .stat-value {
    font-size: 1.5rem;
}
"""


# ---------------------------------------------------------------------------
# PDFReportGenerator
# ---------------------------------------------------------------------------


class PDFReportGenerator:
    """Generates PDF reports from engagement data via WeasyPrint.

    The generator first renders the HTML report using
    :class:`HTMLReportGenerator`, injects PDF-specific CSS overrides (page
    breaks, headers, footers, cover page layout), and converts the result
    to PDF via WeasyPrint.

    Args:
        template_manager: Optional :class:`TemplateManager`.
        template_name:    Template to use for the HTML source.
    """

    def __init__(
        self,
        *,
        template_manager: TemplateManager | None = None,
        template_name: str = "default",
    ) -> None:
        self._html_generator = HTMLReportGenerator(
            template_manager=template_manager,
            template_name=template_name,
        )
        self._pdf_css_overlay: str = _PDF_CSS_OVERLAY

    # -- Public API ----------------------------------------------------------

    def generate(self, data: dict[str, Any], output_path: str) -> str:
        """Generate a PDF report and write it to disk.

        Args:
            data:        The report data dict as returned by
                         :meth:`ReportDataCollector.collect_all`.
            output_path: Filesystem path for the output ``.pdf`` file.

        Returns:
            The absolute path to the generated PDF file.

        Raises:
            ImportError: If WeasyPrint is not installed.
            ValueError:  If the HTML template cannot be rendered.
            OSError:     If the output file cannot be written.
        """
        logger.info("Generating PDF report to %s", output_path)

        # Render HTML
        html_content: str = self._html_generator.render_to_string(data)

        # Inject PDF CSS overlay
        html_content = self._inject_pdf_css(html_content)

        # Convert to PDF
        pdf_bytes: bytes = self._html_to_pdf(html_content)

        # Write output
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(pdf_bytes)

        logger.info(
            "PDF report generated: %s (%d bytes)",
            out.resolve(),
            len(pdf_bytes),
        )
        return str(out.resolve())

    def generate_from_html(self, html_path: str, output_path: str) -> str:
        """Convert an existing HTML report file to PDF.

        Args:
            html_path:   Path to the source HTML report.
            output_path: Filesystem path for the output PDF.

        Returns:
            The absolute path to the generated PDF file.
        """
        logger.info("Converting HTML report %s to PDF", html_path)

        html_content = Path(html_path).read_text(encoding="utf-8")
        html_content = self._inject_pdf_css(html_content)
        pdf_bytes = self._html_to_pdf(html_content)

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(pdf_bytes)

        logger.info(
            "PDF report generated from HTML: %s (%d bytes)",
            out.resolve(),
            len(pdf_bytes),
        )
        return str(out.resolve())

    # -- CSS injection -------------------------------------------------------

    def _inject_pdf_css(self, html_content: str) -> str:
        """Inject PDF-specific CSS overlay into the HTML content.

        Appends a ``<style>`` block just before ``</head>`` (or at the end
        if no ``</head>`` tag is found).

        Args:
            html_content: The HTML report string.

        Returns:
            Modified HTML with PDF CSS injected.
        """
        pdf_style_block = f"\n<style>\n{self._pdf_css_overlay}\n</style>\n"

        if "</head>" in html_content:
            html_content = html_content.replace(
                "</head>", f"{pdf_style_block}</head>", 1
            )
        else:
            # Fallback: append to the end
            html_content += pdf_style_block

        return html_content

    # -- PDF conversion ------------------------------------------------------

    def _html_to_pdf(self, html_content: str) -> bytes:
        """Convert an HTML string to PDF bytes using WeasyPrint.

        Args:
            html_content: The complete HTML document.

        Returns:
            The PDF file content as bytes.

        Raises:
            ImportError: If WeasyPrint is not installed.
        """
        try:
            from weasyprint import HTML as WeasyHTML  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ImportError(
                "WeasyPrint is required for PDF report generation. "
                "Install it with: pip install weasyprint\n"
                "Note: WeasyPrint has system-level dependencies. See "
                "https://doc.courtbouillon.org/weasyprint/stable/first_steps.html "
                "for installation instructions."
            ) from exc

        logger.debug("Converting HTML to PDF via WeasyPrint")
        html_doc = WeasyHTML(string=html_content)
        pdf_bytes: bytes = html_doc.write_pdf()
        return pdf_bytes

    # -- Properties ----------------------------------------------------------

    @property
    def pdf_css_overlay(self) -> str:
        """The current PDF CSS overlay string."""
        return self._pdf_css_overlay

    @pdf_css_overlay.setter
    def pdf_css_overlay(self, css: str) -> None:
        """Override the PDF CSS overlay.

        Args:
            css: The new CSS string.
        """
        self._pdf_css_overlay = css


# ---------------------------------------------------------------------------
# Standalone helper
# ---------------------------------------------------------------------------


def generate_pdf_report(
    data: dict[str, Any],
    output_path: str,
    *,
    template_name: str = "default",
) -> str:
    """Convenience function to generate a PDF report in one call.

    Args:
        data:          The report data dict.
        output_path:   Output file path.
        template_name: Template to use.

    Returns:
        The absolute path to the generated file.
    """
    generator = PDFReportGenerator(template_name=template_name)
    return generator.generate(data, output_path)
