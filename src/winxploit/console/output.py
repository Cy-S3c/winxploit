"""
winxploit.console.output - Rich Console Output Manager
========================================================

Centralises all console output through the ``rich`` library.  Every
user-visible message, table, panel, and status indicator flows through
:class:`ConsoleOutput` so that colour, formatting, and layout remain
consistent across the entire framework.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

if TYPE_CHECKING:
    from winxploit.core.module_base import BaseModule
    from winxploit.core.module_result import CheckResult, ModuleResult
    from winxploit.credentials.credential import Credential
    from winxploit.session.job import Job
    from winxploit.session.session import Session


# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------

_WINXPLOIT_THEME = Theme(
    {
        "success": "bold green",
        "error": "bold red",
        "warning": "bold yellow",
        "info": "bold cyan",
        "muted": "dim",
        "highlight": "bold magenta",
        "prompt.module": "bold bright_blue",
        "opsec.stealth": "bold green",
        "opsec.low": "green",
        "opsec.medium": "yellow",
        "opsec.high": "red",
        "opsec.loud": "bold red",
    }
)


# ---------------------------------------------------------------------------
# Banner art
# ---------------------------------------------------------------------------

_BANNER_BLOCK: list[tuple[str, str]] = [
    ("bright_red",  "  ██╗    ██╗ ██╗ ███╗   ██╗ ██╗  ██╗ ██████╗  ██╗       ██████╗  ██╗ ████████╗"),
    ("bright_red",  "  ██║    ██║ ██║ ████╗  ██║ ╚██╗██╔╝ ██╔══██╗ ██║      ██╔═══██╗ ██║ ╚══██╔══╝"),
    ("bright_red",  "  ██║ █╗ ██║ ██║ ██╔██╗ ██║  ╚███╔╝  ██████╔╝ ██║      ██║   ██║ ██║    ██║   "),
    ("bright_red",  "  ██║███╗██║ ██║ ██║╚██╗██║  ██╔██╗  ██╔═══╝  ██║      ██║   ██║ ██║    ██║   "),
    ("bright_red",  "  ╚███╔███╔╝ ██║ ██║ ╚████║ ██╔╝ ██╗ ██║      ███████╗ ╚██████╔╝ ██║    ██║   "),
    ("bright_red",  "   ╚══╝╚══╝  ╚═╝ ╚═╝  ╚═══╝ ╚═╝  ╚═╝ ╚═╝      ╚══════╝  ╚═════╝  ╚═╝    ╚═╝   "),
]

# Box content lines -- padded dynamically in print_banner to avoid alignment bugs.
_BOX_INNER_WIDTH: int = 57
_BOX_LINES: list[str] = [
    "     .       /\\            Windows Privilege",
    "    /|\\     /  \\           Escalation Framework",
    "   / | \\   /____\\          v0.1.0",
    "  /  |  \\  |    |",
    " /   |   \\ |_@@_|     Hackchive Labs by D4RK V0RT3X",
]

_BANNER_TAGLINE: str = (
    '"Escalate Everything" | Hackchive Labs by D4RK V0RT3X'
)


# ---------------------------------------------------------------------------
# ConsoleOutput
# ---------------------------------------------------------------------------


class ConsoleOutput:
    """Manages all console output with rich formatting.

    Every visual element the user sees -- banners, tables, status messages,
    module info panels -- is rendered through this class to ensure a
    consistent look and feel.

    Parameters
    ----------
    console:
        Optional pre-configured :class:`rich.Console`.  When ``None``, a
        new console is created with the framework theme.
    colour:
        Enable or disable colour output.  Defaults to ``True``.
    """

    def __init__(
        self,
        console: Console | None = None,
        *,
        colour: bool = True,
    ) -> None:
        self.console: Console = console or Console(
            theme=_WINXPLOIT_THEME,
            color_system="auto" if colour else None,
            stderr=False,
        )

    # ------------------------------------------------------------------
    # Banner
    # ------------------------------------------------------------------

    def print_banner(
        self,
        *,
        module_count: int = 0,
        session_count: int = 0,
        credential_count: int = 0,
        job_count: int = 0,
        workspace: str = "default",
    ) -> None:
        """Print the Winxploit ASCII art banner with framework statistics.

        Parameters
        ----------
        module_count:
            Number of loaded modules.
        session_count:
            Number of active sessions.
        credential_count:
            Number of stored credentials.
        job_count:
            Number of background jobs.
        workspace:
            Name of the active workspace.
        """
        # Block letters
        for colour, line in _BANNER_BLOCK:
            self.console.print(f"[bold {colour}]{line}[/bold {colour}]", highlight=False)
        self.console.print()

        # Info box with dynamic padding for perfect alignment
        w = _BOX_INNER_WIDTH
        self.console.print(f"[bold red]       ╔{'═' * w}╗[/bold red]", highlight=False)
        for box_line in _BOX_LINES:
            padded = box_line.ljust(w)
            self.console.print(f"[bold red]       ║{padded}║[/bold red]", highlight=False)
        self.console.print(f"[bold red]       ╚{'═' * w}╝[/bold red]", highlight=False)
        self.console.print()
        self.console.print(f"  [dim italic]{_BANNER_TAGLINE}[/dim italic]")
        self.console.print()

        stats_parts: list[str] = [
            f"[bold]{module_count}[/bold] modules",
            f"[bold]{session_count}[/bold] sessions",
            f"[bold]{credential_count}[/bold] credentials",
            f"[bold]{job_count}[/bold] jobs",
        ]
        stats_line = "  |  ".join(stats_parts)
        self.console.print(f"       {stats_line}")
        self.console.print(f"       Workspace: [bold]{escape(workspace)}[/bold]")
        self.console.print()

    # ------------------------------------------------------------------
    # Module info
    # ------------------------------------------------------------------

    def print_module_info(self, module: BaseModule) -> None:
        """Print a detailed information panel for a module.

        Parameters
        ----------
        module:
            A :class:`BaseModule` instance (or class with the same attrs).
        """
        opsec_colour = self._opsec_colour(getattr(module, "opsec_rating", "medium"))

        lines: list[str] = [
            f"       Name: {escape(module.name)}",
            f"Description: {escape(module.description)}",
            f"    Authors: {escape(', '.join(module.authors) if module.authors else 'N/A')}",
            f" References: {escape(', '.join(module.references[:5]) if module.references else 'N/A')}",
            f"MITRE ATT&CK: {escape(', '.join(module.mitre_attack) if module.mitre_attack else 'N/A')}",
            f"  Target OS: {escape(', '.join(module.target_os) if module.target_os else 'Any')}",
            f" Req. Privs: {escape(', '.join(module.required_privileges) if module.required_privileges else 'N/A')}",
            f"Req. Access: {escape(module.required_access)}",
            f"      OPSEC: [{opsec_colour}]{escape(module.opsec_rating)}[/{opsec_colour}]",
            f"OPSEC Artifacts: {escape(', '.join(module.opsec_artifacts) if module.opsec_artifacts else 'None')}",
            f"Reliability: {escape(module.reliability)}",
            f"    Cleanup: {'Yes' if module.cleanup_supported else 'No'}",
        ]
        if module.evasion_chain:
            lines.append(f"    Evasion: {escape(', '.join(module.evasion_chain))}")

        body = "\n".join(lines)
        panel = Panel(
            body,
            title=f"Module: {escape(module.name)}",
            border_style="blue",
            expand=False,
            padding=(1, 2),
        )
        self.console.print(panel)

        if module.options:
            self.print_options(module)

    def print_options(self, module: BaseModule) -> None:
        """Print the options table for a module.

        Parameters
        ----------
        module:
            A :class:`BaseModule` instance with populated ``options``.
        """
        table = Table(
            title="Module Options",
            show_lines=False,
            expand=False,
            title_style="bold",
        )
        table.add_column("Name", style="bold cyan", min_width=16)
        table.add_column("Current Setting", min_width=18)
        table.add_column("Required", justify="center", min_width=8)
        table.add_column("Description")

        for opt in module.options.values():
            current = str(opt.current) if opt.current is not None else ""
            required = "yes" if opt.required else "no"
            req_style = "bold red" if opt.required and opt.current is None else ""
            table.add_row(
                opt.name,
                escape(current),
                Text(required, style=req_style),
                escape(opt.description),
            )

        self.console.print()
        self.console.print(table)

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    def print_sessions(self, sessions: Sequence[Session]) -> None:
        """Print a table of sessions.

        Parameters
        ----------
        sessions:
            List of session objects.
        """
        if not sessions:
            self.warning("No active sessions.")
            return

        table = Table(title="Active Sessions", expand=False, show_lines=False)
        table.add_column("ID", style="bold", justify="right", min_width=4)
        table.add_column("Host", min_width=15)
        table.add_column("Protocol", min_width=8)
        table.add_column("User", min_width=16)
        table.add_column("Integrity", min_width=8)
        table.add_column("Status", min_width=8)
        table.add_column("Last Active", min_width=19)

        for sess in sessions:
            status_style = "green" if sess.status.value == "active" else "red"
            table.add_row(
                str(sess.id),
                escape(sess.host),
                escape(sess.transport_protocol.value),
                escape(sess.user_context or "?"),
                escape(sess.integrity_level or "?"),
                Text(sess.status.value, style=status_style),
                sess.last_active.strftime("%Y-%m-%d %H:%M:%S") if sess.last_active else "?",
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Credentials
    # ------------------------------------------------------------------

    def print_credentials(self, creds: Sequence[Credential]) -> None:
        """Print a table of credentials.

        Parameters
        ----------
        creds:
            List of credential objects.
        """
        if not creds:
            self.warning("No credentials stored.")
            return

        table = Table(title="Credentials", expand=False, show_lines=False)
        table.add_column("ID", style="bold", justify="right", min_width=4)
        table.add_column("Type", min_width=12)
        table.add_column("Domain", min_width=10)
        table.add_column("Username", min_width=14)
        table.add_column("Value", min_width=16)
        table.add_column("Verified", justify="center", min_width=8)
        table.add_column("Source", min_width=12)

        for cred in creds:
            verified_style = "green" if cred.verified else "dim"
            verified_text = "Yes" if cred.verified else "No"
            masked_value = cred._masked_value() if hasattr(cred, "_masked_value") else "********"
            table.add_row(
                str(cred.id or "?"),
                escape(cred.type.value),
                escape(cred.domain or "."),
                escape(cred.username),
                escape(masked_value),
                Text(verified_text, style=verified_style),
                escape(cred.source_module or "unknown"),
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Hosts
    # ------------------------------------------------------------------

    def print_hosts(self, hosts: Sequence[Any]) -> None:
        """Print a table of hosts.

        Parameters
        ----------
        hosts:
            Sequence of host-like objects with ``ip``, ``hostname``,
            ``os``, ``domain``, etc.
        """
        if not hosts:
            self.warning("No hosts in database.")
            return

        table = Table(title="Hosts", expand=False, show_lines=False)
        table.add_column("ID", style="bold", justify="right", min_width=4)
        table.add_column("IP", min_width=15)
        table.add_column("Hostname", min_width=16)
        table.add_column("OS", min_width=20)
        table.add_column("Domain", min_width=12)
        table.add_column("DC", justify="center", min_width=4)

        for host in hosts:
            ip_val = getattr(host, "ip", "?")
            hostname_val = getattr(host, "hostname", "") or ""
            os_val = getattr(host, "os", "") or ""
            domain_val = getattr(host, "domain", "") or ""
            is_dc = getattr(host, "is_domain_controller", False)
            host_id = getattr(host, "id", "?")
            table.add_row(
                str(host_id),
                escape(str(ip_val)),
                escape(hostname_val),
                escape(os_val),
                escape(domain_val),
                "Y" if is_dc else "",
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Loot
    # ------------------------------------------------------------------

    def print_loot(self, loot_items: Sequence[Any]) -> None:
        """Print a table of loot items.

        Parameters
        ----------
        loot_items:
            Sequence of loot-like objects.
        """
        if not loot_items:
            self.warning("No loot collected.")
            return

        table = Table(title="Loot", expand=False, show_lines=False)
        table.add_column("ID", style="bold", justify="right", min_width=4)
        table.add_column("Type", min_width=12)
        table.add_column("Host", min_width=15)
        table.add_column("Path", min_width=20)
        table.add_column("Description", min_width=20)
        table.add_column("Collected", min_width=19)

        for item in loot_items:
            item_id = getattr(item, "id", "?")
            loot_type = getattr(item, "loot_type", "?")
            host_id = getattr(item, "host_id", "?")
            path = getattr(item, "path", "") or ""
            desc = getattr(item, "description", "") or ""
            collected_at = getattr(item, "collected_at", None)
            ts = collected_at.strftime("%Y-%m-%d %H:%M:%S") if collected_at else "?"
            table.add_row(
                str(item_id),
                escape(str(loot_type)),
                str(host_id),
                escape(path[:40]),
                escape(desc[:40]),
                ts,
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Search results
    # ------------------------------------------------------------------

    def print_search_results(self, results: Sequence[type[BaseModule]]) -> None:
        """Print a table of module search results.

        Parameters
        ----------
        results:
            List of module *classes* matching a search query.
        """
        if not results:
            self.warning("No modules found matching the search criteria.")
            return

        table = Table(title="Search Results", expand=False, show_lines=False)
        table.add_column("#", style="dim", justify="right", min_width=3)
        table.add_column("Name", style="bold cyan", min_width=30)
        table.add_column("OPSEC", min_width=8)
        table.add_column("Reliability", min_width=12)
        table.add_column("Description", min_width=30)

        for idx, mod_cls in enumerate(results, start=1):
            opsec_colour = self._opsec_colour(mod_cls.opsec_rating)
            table.add_row(
                str(idx),
                escape(mod_cls.name),
                Text(mod_cls.opsec_rating, style=opsec_colour),
                escape(mod_cls.reliability),
                escape(mod_cls.description[:60]),
            )

        self.console.print(table)
        self.console.print(
            f"\n  [dim]{len(results)} module(s) matched.[/dim]"
        )

    # ------------------------------------------------------------------
    # Jobs
    # ------------------------------------------------------------------

    def print_jobs(self, jobs: Sequence[Job]) -> None:
        """Print a table of background jobs.

        Parameters
        ----------
        jobs:
            List of :class:`Job` objects.
        """
        if not jobs:
            self.warning("No background jobs.")
            return

        table = Table(title="Background Jobs", expand=False, show_lines=False)
        table.add_column("ID", style="bold", justify="right", min_width=4)
        table.add_column("Name", min_width=20)
        table.add_column("Session", justify="right", min_width=8)
        table.add_column("Module", min_width=20)
        table.add_column("Status", min_width=10)
        table.add_column("Elapsed", justify="right", min_width=10)

        for job in jobs:
            status_style = {
                "running": "bold green",
                "pending": "yellow",
                "completed": "green",
                "failed": "red",
                "cancelled": "dim",
            }.get(job.status.value, "")
            elapsed = f"{job.elapsed:.1f}s" if job.elapsed is not None else "-"
            table.add_row(
                str(job.id),
                escape(job.name),
                str(job.session_id),
                escape(job.module_name or "-"),
                Text(job.status.value, style=status_style),
                elapsed,
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Help
    # ------------------------------------------------------------------

    def print_help(
        self,
        commands: dict[str, str],
        *,
        title: str = "Available Commands",
    ) -> None:
        """Print a help table of available commands.

        Parameters
        ----------
        commands:
            Mapping of command name to short description.
        title:
            Table title.
        """
        table = Table(title=title, expand=False, show_lines=False)
        table.add_column("Command", style="bold cyan", min_width=14)
        table.add_column("Description")

        for cmd_name, description in sorted(commands.items()):
            table.add_row(cmd_name, description)

        self.console.print(table)

    # ------------------------------------------------------------------
    # Module result
    # ------------------------------------------------------------------

    def print_module_result(self, result: ModuleResult) -> None:
        """Print the result of a module execution.

        Parameters
        ----------
        result:
            A :class:`ModuleResult` from a module's ``run()`` method.
        """
        if result.success:
            self.success("Module execution completed successfully.")
        else:
            self.error(f"Module execution failed: {result.error}")

        if result.output:
            self.console.print()
            self.console.print(
                Panel(
                    escape(result.output),
                    title="Module Output",
                    border_style="green" if result.success else "red",
                    expand=False,
                    padding=(1, 2),
                )
            )

        if result.credentials_found:
            self.info(f"Credentials found: {len(result.credentials_found)}")
            for cred_info in result.credentials_found:
                self.console.print(
                    f"  [bold]+[/bold] {escape(cred_info.domain)}\\{escape(cred_info.username)} "
                    f"({escape(cred_info.cred_type)})"
                )

        if result.sessions_opened:
            self.info(f"Sessions opened: {len(result.sessions_opened)}")
            for sess_info in result.sessions_opened:
                self.console.print(
                    f"  [bold]+[/bold] Session #{sess_info.session_id} -> "
                    f"{escape(sess_info.host)} via {escape(sess_info.transport)} "
                    f"as {escape(sess_info.user_context)}"
                )

        if result.artifacts_created:
            self.warning(f"Artifacts created: {len(result.artifacts_created)}")
            for artifact in result.artifacts_created:
                self.console.print(
                    f"  [dim]![/dim] {escape(str(artifact.artifact_type))}: "
                    f"{escape(artifact.path)} ({escape(str(artifact.action))})"
                )

        if result.next_recommended:
            self.info("Recommended next modules:")
            for mod_name in result.next_recommended:
                self.console.print(f"  [dim]->[/dim] {escape(mod_name)}")

        duration = result.duration_seconds
        self.console.print(
            f"\n  [dim]Execution time: {duration:.2f}s[/dim]"
        )

    def print_check_result(self, result: CheckResult) -> None:
        """Print the result of a module check.

        Parameters
        ----------
        result:
            A :class:`CheckResult` from a module's ``check()`` method.
        """
        if result.vulnerable:
            confidence_pct = int(result.confidence * 100)
            self.success(
                f"Target appears VULNERABLE (confidence: {confidence_pct}%)"
            )
        else:
            self.error("Target does NOT appear vulnerable.")

        if result.details:
            self.console.print(f"  [dim]{escape(result.details)}[/dim]")

        if result.requirements:
            self.warning("Unmet requirements:")
            for req in result.requirements:
                self.console.print(f"  [dim]-[/dim] {escape(req)}")

    # ------------------------------------------------------------------
    # Workspace
    # ------------------------------------------------------------------

    def print_workspaces(
        self,
        workspaces: Sequence[Any],
        *,
        current_name: str = "",
    ) -> None:
        """Print a table of workspaces.

        Parameters
        ----------
        workspaces:
            Sequence of :class:`WorkspaceMeta` objects.
        current_name:
            Name of the currently active workspace (highlighted).
        """
        if not workspaces:
            self.warning("No workspaces found.")
            return

        table = Table(title="Workspaces", expand=False, show_lines=False)
        table.add_column("", min_width=2)
        table.add_column("Name", style="bold", min_width=16)
        table.add_column("Description", min_width=24)
        table.add_column("Created", min_width=19)
        table.add_column("Targets", min_width=16)

        for ws in workspaces:
            marker = "*" if ws.name == current_name else ""
            name_style = "bold green" if ws.name == current_name else ""
            table.add_row(
                Text(marker, style="bold green"),
                Text(ws.name, style=name_style),
                escape(ws.description or ""),
                ws.created_at[:19] if ws.created_at else "?",
                escape(ws.target_range or ""),
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Status messages
    # ------------------------------------------------------------------

    def status(self, msg: str) -> None:
        """Print a ``[*]`` status message.

        Parameters
        ----------
        msg:
            Message text.
        """
        self.console.print(f"[info][*][/info] {msg}")

    def success(self, msg: str) -> None:
        """Print a ``[+]`` success message.

        Parameters
        ----------
        msg:
            Message text.
        """
        self.console.print(f"[success][+][/success] {msg}")

    def error(self, msg: str) -> None:
        """Print a ``[-]`` error message.

        Parameters
        ----------
        msg:
            Message text.
        """
        self.console.print(f"[error][-][/error] {msg}")

    def warning(self, msg: str) -> None:
        """Print a ``[!]`` warning message.

        Parameters
        ----------
        msg:
            Message text.
        """
        self.console.print(f"[warning][!][/warning] {msg}")

    def print_raw(self, text: str) -> None:
        """Print raw text without any additional formatting.

        Parameters
        ----------
        text:
            Plain text to print.
        """
        self.console.print(text, highlight=False)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _opsec_colour(rating: str) -> str:
        """Map an OPSEC rating string to a rich colour style name."""
        mapping: dict[str, str] = {
            "stealth": "bold green",
            "low": "green",
            "medium": "yellow",
            "high": "red",
            "loud": "bold red",
        }
        return mapping.get(rating.lower(), "dim")
