"""
winxploit.utils.formatting - Rich Output Formatting
=====================================================

Provides presentation helpers for the Winxploit console:

* :func:`format_table` -- generic table builder.
* :func:`format_credential`, :func:`format_session`, :func:`format_host`,
  :func:`format_module_info` -- rich panels for domain objects.
* :func:`success`, :func:`error`, :func:`warning`, :func:`info` -- coloured
  single-line console messages.
* :func:`banner` -- ASCII art startup banner.

All functions degrade gracefully if ``rich`` is not installed, falling
back to plain-text representations.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import Any

# ---------------------------------------------------------------------------
# Lazy Rich imports with fallback
# ---------------------------------------------------------------------------

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.theme import Theme

    _RICH_AVAILABLE = True
except ImportError:  # pragma: no cover
    _RICH_AVAILABLE = False

# Framework-wide console singleton (lazy-initialised)
_console: Console | None = None

_THEME = Theme(
    {
        "success": "bold green",
        "error": "bold red",
        "warning": "bold yellow",
        "info": "bold cyan",
        "muted": "dim",
        "highlight": "bold magenta",
    }
) if _RICH_AVAILABLE else None


def _get_console() -> Console:
    """Return (or create) the framework-wide Rich console."""
    global _console
    if _console is None:
        if _RICH_AVAILABLE:
            _console = Console(theme=_THEME, stderr=False)
        else:
            # Minimal shim so callers don't crash
            _console = Console()  # type: ignore[call-arg]
    return _console


# ---------------------------------------------------------------------------
# Table formatting
# ---------------------------------------------------------------------------


def format_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    title: str | None = None,
    show_lines: bool = False,
) -> Table | str:
    """Build a Rich :class:`Table` (or a plain-text fallback).

    Parameters
    ----------
    headers:
        Column header labels.
    rows:
        Iterable of row tuples / lists.
    title:
        Optional title displayed above the table.
    show_lines:
        If ``True``, draw horizontal lines between rows.

    Returns
    -------
    Table | str
        A Rich ``Table`` object if ``rich`` is installed, otherwise a
        formatted plain-text string.
    """
    if not _RICH_AVAILABLE:
        return _plain_table(headers, rows, title)

    table = Table(title=title, show_lines=show_lines, expand=False)
    for hdr in headers:
        table.add_column(str(hdr), overflow="fold")
    for row in rows:
        table.add_row(*(str(cell) for cell in row))
    return table


# ---------------------------------------------------------------------------
# Domain-object panels
# ---------------------------------------------------------------------------


def format_credential(cred: Any) -> Panel | str:
    """Render a :class:`~winxploit.credentials.Credential` as a Rich panel.

    Parameters
    ----------
    cred:
        A ``Credential`` instance (duck-typed to avoid circular imports).

    Returns
    -------
    Panel | str
        Rich ``Panel`` or plain-text fallback.
    """
    lines: list[str] = [
        f"[bold]ID:[/bold]       {cred.id}",
        f"[bold]Type:[/bold]     {cred.type.value}",
        f"[bold]Domain:[/bold]   {cred.domain or '(none)'}",
        f"[bold]Username:[/bold] {cred.username}",
        f"[bold]Value:[/bold]    {_mask_secret(cred)}",
        f"[bold]Verified:[/bold] {'Yes' if cred.verified else 'No'}",
    ]

    if cred.verified_protocols:
        lines.append(f"[bold]Protocols:[/bold] {', '.join(cred.verified_protocols)}")
    if cred.admin_on:
        lines.append(f"[bold]Admin On:[/bold]  {', '.join(cred.admin_on)}")
    if cred.source_module:
        lines.append(f"[bold]Source:[/bold]   {cred.source_module}")
    if cred.source_host:
        lines.append(f"[bold]Host:[/bold]     {cred.source_host}")
    if cred.tags:
        lines.append(f"[bold]Tags:[/bold]     {', '.join(cred.tags)}")
    if cred.notes:
        lines.append(f"[bold]Notes:[/bold]    {cred.notes[:120]}")
    lines.append(f"[bold]Obtained:[/bold] {cred.obtained_at:%Y-%m-%d %H:%M:%S UTC}")

    if cred.parent_credential_id is not None:
        lines.append(f"[bold]Parent ID:[/bold] {cred.parent_credential_id}")

    body = "\n".join(lines)

    if _RICH_AVAILABLE:
        border_style = "green" if cred.verified else "yellow"
        return Panel(
            body,
            title=f"Credential #{cred.id}",
            border_style=border_style,
            expand=False,
        )
    return _strip_markup(body)


def format_session(session: Any) -> Panel | str:
    """Render a session object as a Rich panel.

    Parameters
    ----------
    session:
        A session-like object with attributes ``id``, ``host``, ``port``,
        ``protocol``, ``username``, ``status``, ``opened_at``.

    Returns
    -------
    Panel | str
    """
    sid = getattr(session, "id", "?")
    host = getattr(session, "host", "?")
    port = getattr(session, "port", "?")
    protocol = getattr(session, "protocol", "?")
    username = getattr(session, "username", "?")
    status = getattr(session, "status", "?")
    opened_at = getattr(session, "opened_at", "?")

    lines: list[str] = [
        f"[bold]ID:[/bold]       {sid}",
        f"[bold]Host:[/bold]     {host}:{port}",
        f"[bold]Protocol:[/bold] {protocol}",
        f"[bold]User:[/bold]     {username}",
        f"[bold]Status:[/bold]   {status}",
        f"[bold]Opened:[/bold]   {opened_at}",
    ]

    body = "\n".join(lines)

    if _RICH_AVAILABLE:
        colour = "green" if str(status).lower() in ("active", "open") else "red"
        return Panel(body, title=f"Session #{sid}", border_style=colour, expand=False)
    return _strip_markup(body)


def format_module_info(module: Any) -> Panel | str:
    """Render module metadata as a Rich panel.

    Parameters
    ----------
    module:
        A module-like object with attributes ``name``, ``description``,
        ``author``, ``references``, ``options``, ``mitre_ids``.

    Returns
    -------
    Panel | str
    """
    name = getattr(module, "name", "?")
    description = getattr(module, "description", "")
    author = getattr(module, "author", "?")
    references = getattr(module, "references", [])
    mitre_ids = getattr(module, "mitre_ids", [])
    reliability = getattr(module, "reliability", "?")
    opsec = getattr(module, "opsec_rating", "?")

    lines: list[str] = [
        f"[bold]Name:[/bold]        {name}",
        f"[bold]Description:[/bold] {description}",
        f"[bold]Author:[/bold]      {author}",
        f"[bold]Reliability:[/bold] {reliability}",
        f"[bold]OPSEC:[/bold]       {opsec}",
    ]

    if mitre_ids:
        lines.append(f"[bold]MITRE:[/bold]       {', '.join(mitre_ids)}")
    if references:
        lines.append("[bold]References:[/bold]")
        for ref in references[:5]:
            lines.append(f"  - {ref}")

    # Module options table
    options = getattr(module, "options", None)
    if options:
        lines.append("")
        lines.append("[bold]Options:[/bold]")
        for opt in options:
            opt_name = getattr(opt, "name", str(opt))
            opt_required = getattr(opt, "required", False)
            opt_default = getattr(opt, "default", "")
            opt_desc = getattr(opt, "description", "")
            req_marker = "*" if opt_required else " "
            lines.append(f"  {req_marker} {opt_name:<20} {opt_default!s:<15} {opt_desc}")

    body = "\n".join(lines)

    if _RICH_AVAILABLE:
        return Panel(body, title=f"Module: {name}", border_style="blue", expand=False)
    return _strip_markup(body)


def format_host(host: Any) -> Panel | str:
    """Render a host object as a Rich panel.

    Parameters
    ----------
    host:
        A host-like object with attributes ``ip``, ``hostname``,
        ``os_info``, ``open_ports``, ``domain``, ``status``.

    Returns
    -------
    Panel | str
    """
    ip = getattr(host, "ip", "?")
    hostname = getattr(host, "hostname", "")
    os_info = getattr(host, "os_info", "")
    open_ports = getattr(host, "open_ports", [])
    domain = getattr(host, "domain", "")
    status = getattr(host, "status", "unknown")

    lines: list[str] = [
        f"[bold]IP:[/bold]       {ip}",
    ]
    if hostname:
        lines.append(f"[bold]Hostname:[/bold] {hostname}")
    if domain:
        lines.append(f"[bold]Domain:[/bold]   {domain}")
    if os_info:
        lines.append(f"[bold]OS:[/bold]       {os_info}")
    lines.append(f"[bold]Status:[/bold]   {status}")
    if open_ports:
        ports_str = ", ".join(str(p) for p in open_ports[:20])
        lines.append(f"[bold]Ports:[/bold]    {ports_str}")

    body = "\n".join(lines)

    if _RICH_AVAILABLE:
        colour = "green" if str(status).lower() in ("up", "alive") else "dim"
        return Panel(body, title=f"Host: {ip}", border_style=colour, expand=False)
    return _strip_markup(body)


# ---------------------------------------------------------------------------
# Coloured message helpers
# ---------------------------------------------------------------------------


def success(msg: str) -> None:
    """Print a green success message to the console.

    Parameters
    ----------
    msg:
        Message text.
    """
    console = _get_console()
    if _RICH_AVAILABLE:
        console.print(f"[success][+][/success] {msg}")
    else:
        print(f"[+] {msg}", file=sys.stdout)


def error(msg: str) -> None:
    """Print a red error message to the console.

    Parameters
    ----------
    msg:
        Message text.
    """
    console = _get_console()
    if _RICH_AVAILABLE:
        console.print(f"[error][-][/error] {msg}")
    else:
        print(f"[-] {msg}", file=sys.stderr)


def warning(msg: str) -> None:
    """Print a yellow warning message to the console.

    Parameters
    ----------
    msg:
        Message text.
    """
    console = _get_console()
    if _RICH_AVAILABLE:
        console.print(f"[warning][!][/warning] {msg}")
    else:
        print(f"[!] {msg}", file=sys.stderr)


def info(msg: str) -> None:
    """Print a cyan informational message to the console.

    Parameters
    ----------
    msg:
        Message text.
    """
    console = _get_console()
    if _RICH_AVAILABLE:
        console.print(f"[info][*][/info] {msg}")
    else:
        print(f"[*] {msg}", file=sys.stdout)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

_BANNER_ART: str = r"""
 __      __  .__                        .__          .__   __
/  \    /  \ |__|  ____  ___  ___ ____  |  |   ____  |__|_/  |_
\   \/\/   / |  | /    \ \  \/  //  _ \ |  |  /  _ \ |  |\   __\
 \        /  |  ||   |  \ >    <(  <_> )|  |_(  <_> )|  | |  |
  \__/\  /   |__||___|  //__/\_ \\____/ |____/\____/ |__| |__|
       \/              \/       \/
"""

_BANNER_TAGLINE: str = (
    "Windows Privilege Escalation Framework | Hackchive Labs"
)


def banner() -> None:
    """Print the Winxploit ASCII art banner to the console."""
    console = _get_console()
    if _RICH_AVAILABLE:
        console.print(f"[bold red]{_BANNER_ART}[/bold red]", highlight=False)
        console.print(f"  [dim]{_BANNER_TAGLINE}[/dim]")
        console.print()
    else:
        print(_BANNER_ART)
        print(f"  {_BANNER_TAGLINE}")
        print()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _mask_secret(cred: Any) -> str:
    """Return a masked representation of a credential's secret value."""
    if hasattr(cred, "to_display"):
        # Use the credential's own display method, but extract just the
        # value portion (after the last " : ").
        display = cred.to_display()
        if " : " in display:
            return display.rsplit(" : ", 1)[1]
    value = getattr(cred, "value", "")
    if not value:
        return "<empty>"
    if len(value) > 4:
        return f"{value[:2]}{'*' * 8}{value[-2:]}"
    return "********"


def _plain_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    title: str | None,
) -> str:
    """Format a table as plain text when Rich is unavailable."""
    lines: list[str] = []
    if title:
        lines.append(title)
        lines.append("=" * len(title))

    if not rows:
        lines.append("(no data)")
        return "\n".join(lines)

    # Compute column widths
    col_widths = [len(str(h)) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(col_widths):
                col_widths[i] = max(col_widths[i], len(str(cell)))

    # Header line
    header_line = "  ".join(
        str(h).ljust(col_widths[i]) for i, h in enumerate(headers)
    )
    lines.append(header_line)
    lines.append("  ".join("-" * w for w in col_widths))

    # Data rows
    for row in rows:
        row_line = "  ".join(
            str(cell).ljust(col_widths[i]) if i < len(col_widths) else str(cell)
            for i, cell in enumerate(row)
        )
        lines.append(row_line)

    return "\n".join(lines)


def _strip_markup(text: str) -> str:
    """Remove Rich markup tags for plain-text fallback."""
    import re

    return re.sub(r"\[/?[^\]]*\]", "", text)
