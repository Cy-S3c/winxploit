"""
winxploit.api.routes.reports - Report Generation Routes
=========================================================

Provides REST endpoints for generating engagement reports in various
formats and downloading them.

Endpoints
---------
* ``POST /api/v1/reports/html``         -- Generate HTML report.
* ``POST /api/v1/reports/pdf``          -- Generate PDF report.
* ``POST /api/v1/reports/json``         -- Generate JSON export.
* ``GET  /api/v1/reports/{id}/download``-- Download a generated report.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse

from winxploit.api.auth import APIKey, require_api_key, require_scope
from winxploit.api.schemas import (
    ReportRequest,
    ReportResponse,
)

logger = logging.getLogger("winxploit.api.routes.reports")

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

# ---------------------------------------------------------------------------
# Service dependency
# ---------------------------------------------------------------------------

_db_session_factory: Any = None
_reports_dir: Path = Path(tempfile.gettempdir()) / "winxploit_reports"


def set_report_services(
    db_session_factory: Any = None,
    reports_dir: Path | str | None = None,
) -> None:
    """Inject services into this router module."""
    global _db_session_factory, _reports_dir
    _db_session_factory = db_session_factory
    if reports_dir:
        _reports_dir = Path(reports_dir)


def _get_db():
    if _db_session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialised.",
        )
    return _db_session_factory


# ---------------------------------------------------------------------------
# Report data gathering
# ---------------------------------------------------------------------------


async def _gather_report_data(body: ReportRequest) -> dict[str, Any]:
    """Query the database and assemble data for report generation."""
    from sqlalchemy import select

    from winxploit.database.models import Credential, EventLog, Finding, Host, Loot
    from winxploit.database.models import Session as SessionModel

    data: dict[str, Any] = {
        "title": body.title,
        "generated_at": datetime.now(UTC).isoformat(),
    }

    db_factory = _get_db()
    async with db_factory() as session:
        if body.include_hosts:
            stmt = select(Host)
            if body.host_ids:
                stmt = stmt.where(Host.id.in_(body.host_ids))
            result = await session.execute(stmt)
            hosts = result.scalars().all()
            data["hosts"] = [
                {
                    "id": h.id,
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "os": h.os,
                    "domain": h.domain,
                    "is_dc": h.is_domain_controller,
                    "services": [
                        {"port": s.port, "protocol": s.protocol, "name": s.name, "state": s.state}
                        for s in getattr(h, "services", [])
                    ],
                }
                for h in hosts
            ]

        if body.include_credentials:
            result = await session.execute(select(Credential))
            creds = result.scalars().all()
            data["credentials"] = [
                {
                    "id": c.id,
                    "type": c.cred_type,
                    "domain": c.domain,
                    "username": c.username,
                    "verified": c.verified,
                    "source_module": c.source_module,
                }
                for c in creds
            ]

        if body.include_sessions:
            result = await session.execute(select(SessionModel))
            sessions = result.scalars().all()
            data["sessions"] = [
                {
                    "id": s.id,
                    "host_id": s.host_id,
                    "transport": s.transport,
                    "user_context": s.user_context,
                    "integrity_level": s.integrity_level,
                    "status": s.status,
                }
                for s in sessions
            ]

        if body.include_loot:
            result = await session.execute(select(Loot))
            loot_items = result.scalars().all()
            data["loot"] = [
                {
                    "id": l.id,
                    "type": l.loot_type,
                    "description": l.description,
                    "path": l.path,
                    "module": l.module_name,
                }
                for l in loot_items
            ]

        if body.include_findings:
            result = await session.execute(select(Finding))
            findings = result.scalars().all()
            data["findings"] = [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "description": f.description,
                    "remediation": f.remediation,
                    "host_id": f.host_id,
                }
                for f in findings
            ]

        if body.include_timeline:
            stmt = select(EventLog).order_by(EventLog.timestamp.asc()).limit(1000)
            result = await session.execute(stmt)
            events = result.scalars().all()
            data["timeline"] = [
                {
                    "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                    "action": e.action,
                    "severity": e.severity,
                    "module": e.module_name,
                }
                for e in events
            ]

    return data


# ---------------------------------------------------------------------------
# Report generators
# ---------------------------------------------------------------------------


def _generate_html_report(data: dict[str, Any], output_path: Path) -> None:
    """Generate an HTML engagement report."""
    html_parts = [
        "<!DOCTYPE html>",
        "<html><head>",
        f"<title>{data.get('title', 'Report')}</title>",
        "<style>",
        "body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; background: #f5f5f5; }",
        ".container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }",
        "h1 { color: #1a1a2e; border-bottom: 3px solid #e94560; padding-bottom: 10px; }",
        "h2 { color: #16213e; margin-top: 30px; }",
        "table { border-collapse: collapse; width: 100%; margin: 15px 0; }",
        "th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }",
        "th { background: #16213e; color: white; }",
        "tr:nth-child(even) { background: #f9f9f9; }",
        ".severity-critical { color: #d32f2f; font-weight: bold; }",
        ".severity-high { color: #f57c00; font-weight: bold; }",
        ".severity-medium { color: #fbc02d; }",
        ".severity-low { color: #388e3c; }",
        ".stat { display: inline-block; padding: 15px 25px; margin: 5px; background: #16213e; color: white; border-radius: 5px; }",
        ".stat .number { font-size: 24px; font-weight: bold; }",
        "</style>",
        "</head><body><div class='container'>",
        f"<h1>{data.get('title', 'Winxploit Engagement Report')}</h1>",
        f"<p>Generated: {data.get('generated_at', 'N/A')}</p>",
    ]

    # Summary stats.
    html_parts.append("<h2>Summary</h2><div>")
    for section in ["hosts", "credentials", "sessions", "findings", "loot"]:
        count = len(data.get(section, []))
        html_parts.append(f"<div class='stat'><div class='number'>{count}</div>{section.title()}</div>")
    html_parts.append("</div>")

    # Hosts table.
    if data.get("hosts"):
        html_parts.append("<h2>Hosts</h2><table><tr><th>ID</th><th>IP</th><th>Hostname</th><th>OS</th><th>Domain</th><th>DC</th><th>Services</th></tr>")
        for h in data["hosts"]:
            svcs = ", ".join(f"{s['port']}/{s['protocol']}" for s in h.get("services", []))
            html_parts.append(
                f"<tr><td>{h['id']}</td><td>{h['ip']}</td><td>{h.get('hostname', '')}</td>"
                f"<td>{h.get('os', '')}</td><td>{h.get('domain', '')}</td>"
                f"<td>{'Yes' if h.get('is_dc') else 'No'}</td><td>{svcs}</td></tr>"
            )
        html_parts.append("</table>")

    # Findings table.
    if data.get("findings"):
        html_parts.append("<h2>Findings</h2><table><tr><th>ID</th><th>Title</th><th>Severity</th><th>Host</th><th>Remediation</th></tr>")
        for f in data["findings"]:
            sev_class = f"severity-{f.get('severity', 'low').lower()}"
            html_parts.append(
                f"<tr><td>{f['id']}</td><td>{f['title']}</td>"
                f"<td class='{sev_class}'>{f.get('severity', '')}</td>"
                f"<td>{f.get('host_id', '')}</td>"
                f"<td>{f.get('remediation', '')}</td></tr>"
            )
        html_parts.append("</table>")

    # Credentials table.
    if data.get("credentials"):
        html_parts.append("<h2>Credentials</h2><table><tr><th>ID</th><th>Type</th><th>Domain</th><th>Username</th><th>Verified</th><th>Source</th></tr>")
        for c in data["credentials"]:
            html_parts.append(
                f"<tr><td>{c['id']}</td><td>{c['type']}</td><td>{c.get('domain', '')}</td>"
                f"<td>{c['username']}</td><td>{'Yes' if c.get('verified') else 'No'}</td>"
                f"<td>{c.get('source_module', '')}</td></tr>"
            )
        html_parts.append("</table>")

    # Loot table.
    if data.get("loot"):
        html_parts.append("<h2>Loot</h2><table><tr><th>ID</th><th>Type</th><th>Description</th><th>Module</th></tr>")
        for l_item in data["loot"]:
            html_parts.append(
                f"<tr><td>{l_item['id']}</td><td>{l_item['type']}</td>"
                f"<td>{l_item.get('description', '')}</td>"
                f"<td>{l_item.get('module', '')}</td></tr>"
            )
        html_parts.append("</table>")

    html_parts.append("</div></body></html>")

    output_path.write_text("\n".join(html_parts), encoding="utf-8")


def _generate_json_report(data: dict[str, Any], output_path: Path) -> None:
    """Generate a JSON export of the engagement data."""
    output_path.write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get(
    "/",
    summary="List generated reports",
    dependencies=[Depends(require_scope("read"))],
)
async def list_reports(
    key: APIKey = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """List all previously generated reports."""
    results: list[dict[str, Any]] = []
    if not _reports_dir.is_dir():
        return results
    for f in sorted(_reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.is_file() and not f.name.endswith("_tmp.html"):
            stat = f.stat()
            report_id = f.stem
            results.append({
                "id": report_id,
                "name": f.name,
                "format": f.suffix.lstrip("."),
                "path": str(f),
                "status": "complete",
                "size": stat.st_size,
                "created_at": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
            })
    return results


@router.post(
    "/html",
    response_model=ReportResponse,
    summary="Generate HTML report",
    dependencies=[Depends(require_scope("admin"))],
)
async def generate_html_report(
    body: ReportRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Generate an HTML engagement report."""
    report_id = uuid4().hex[:16]
    _reports_dir.mkdir(parents=True, exist_ok=True)
    output_path = _reports_dir / f"{report_id}.html"

    data = await _gather_report_data(body)
    _generate_html_report(data, output_path)

    size = output_path.stat().st_size
    return {
        "report_id": report_id,
        "format": "html",
        "status": "generated",
        "download_url": f"/api/v1/reports/{report_id}/download",
        "size_bytes": size,
        "generated_at": datetime.now(UTC).isoformat(),
    }


@router.post(
    "/pdf",
    response_model=ReportResponse,
    summary="Generate PDF report",
    dependencies=[Depends(require_scope("admin"))],
)
async def generate_pdf_report(
    body: ReportRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Generate a PDF engagement report.

    Falls back to HTML if PDF generation libraries are not available.
    """
    report_id = uuid4().hex[:16]
    _reports_dir.mkdir(parents=True, exist_ok=True)

    data = await _gather_report_data(body)

    # Try to use weasyprint for PDF generation.
    try:
        import weasyprint  # type: ignore[import-untyped]
        html_path = _reports_dir / f"{report_id}_tmp.html"
        pdf_path = _reports_dir / f"{report_id}.pdf"
        _generate_html_report(data, html_path)
        weasyprint.HTML(filename=str(html_path)).write_pdf(str(pdf_path))
        html_path.unlink(missing_ok=True)
        fmt = "pdf"
        output_path = pdf_path
    except ImportError:
        # Fallback: generate HTML and note it in the response.
        logger.warning("weasyprint not installed; falling back to HTML report.")
        output_path = _reports_dir / f"{report_id}.html"
        _generate_html_report(data, output_path)
        fmt = "html"

    size = output_path.stat().st_size
    return {
        "report_id": report_id,
        "format": fmt,
        "status": "generated",
        "download_url": f"/api/v1/reports/{report_id}/download",
        "size_bytes": size,
        "generated_at": datetime.now(UTC).isoformat(),
    }


@router.post(
    "/json",
    response_model=ReportResponse,
    summary="Generate JSON export",
    dependencies=[Depends(require_scope("admin"))],
)
async def generate_json_report(
    body: ReportRequest,
    key: APIKey = Depends(require_api_key),
) -> dict[str, Any]:
    """Generate a JSON data export of the engagement."""
    report_id = uuid4().hex[:16]
    _reports_dir.mkdir(parents=True, exist_ok=True)
    output_path = _reports_dir / f"{report_id}.json"

    data = await _gather_report_data(body)
    _generate_json_report(data, output_path)

    size = output_path.stat().st_size
    return {
        "report_id": report_id,
        "format": "json",
        "status": "generated",
        "download_url": f"/api/v1/reports/{report_id}/download",
        "size_bytes": size,
        "generated_at": datetime.now(UTC).isoformat(),
    }


@router.get(
    "/{report_id}/download",
    summary="Download report",
    dependencies=[Depends(require_scope("admin"))],
)
async def download_report(
    report_id: str,
    key: APIKey = Depends(require_api_key),
) -> FileResponse:
    """Download a previously generated report."""
    # Search for the report file.
    for ext in ("html", "pdf", "json"):
        path = _reports_dir / f"{report_id}.{ext}"
        if path.exists():
            media_types = {
                "html": "text/html",
                "pdf": "application/pdf",
                "json": "application/json",
            }
            return FileResponse(
                path=str(path),
                media_type=media_types[ext],
                filename=f"winxploit_report_{report_id}.{ext}",
            )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Report not found: {report_id}",
    )
