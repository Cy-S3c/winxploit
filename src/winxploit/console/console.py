"""
winxploit.console.console - Interactive Console (REPL)
=======================================================

Implements :class:`WinxploitConsole`, the Metasploit-style interactive
console that drives the Winxploit framework.  Key characteristics:

* **prompt_toolkit**-powered input with readline-style editing and
  key-bindings (vi *and* emacs mode).
* Context-aware prompt that changes to reflect the active module::

      winxploit >
      winxploit escalate(potato/auto) >
      winxploit recon(profiler) >

* Tab completion for commands, module paths, options, and values.
* Persistent command history stored at ``~/.winxploit/history``.
* Ctrl+C cancels the current operation without exiting.
* ``exit`` / ``quit`` triggers graceful shutdown.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any

from prompt_toolkit import PromptSession
from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
from prompt_toolkit.history import FileHistory, InMemoryHistory
from prompt_toolkit.patch_stdout import patch_stdout

from winxploit.console.commands import ALIASES, COMMANDS
from winxploit.console.completer import WinxploitCompleter
from winxploit.console.output import ConsoleOutput
from winxploit.core.exceptions import WinxploitError
from winxploit.core.module_base import BaseModule

if TYPE_CHECKING:
    from winxploit.core.config import Config
    from winxploit.core.event_bus import EventBus
    from winxploit.core.module_loader import ModuleLoader
    from winxploit.core.workspace import WorkspaceManager
    from winxploit.credentials.store import CredentialStore
    from winxploit.database.engine import DatabaseEngine
    from winxploit.session.manager import SessionManager

logger = logging.getLogger("winxploit.console")


class WinxploitConsole:
    """Metasploit-style interactive console with tab completion and rich output.

    The console holds references to every major framework subsystem so that
    commands (implemented in :mod:`winxploit.console.commands`) can
    inspect and mutate framework state.

    Parameters
    ----------
    config:
        Framework configuration.
    event_bus:
        Async event bus for publishing console events.
    module_loader:
        Loaded module registry.
    session_manager:
        Session lifecycle manager.
    credential_store:
        In-memory credential store.
    workspace_manager:
        Workspace management.
    db:
        Async database engine (optional).
    output:
        Pre-configured :class:`ConsoleOutput` (optional; one is created
        automatically if not supplied).
    """

    def __init__(
        self,
        *,
        config: Config,
        event_bus: EventBus,
        module_loader: ModuleLoader,
        session_manager: SessionManager,
        credential_store: CredentialStore,
        workspace_manager: WorkspaceManager,
        db: DatabaseEngine | None = None,
        output: ConsoleOutput | None = None,
    ) -> None:
        # Framework subsystems
        self.config: Config = config
        self.event_bus: EventBus = event_bus
        self.module_loader: ModuleLoader = module_loader
        self.session_manager: SessionManager = session_manager
        self.credential_store: CredentialStore = credential_store
        self.workspace_manager: WorkspaceManager = workspace_manager
        self.db: DatabaseEngine | None = db

        # Console state
        self.output: ConsoleOutput = output or ConsoleOutput(
            colour=bool(config.get("general.colour", True)),
        )
        self.current_module: BaseModule | None = None
        self.global_options: dict[str, Any] = {}
        self.running: bool = False
        self.command_history: list[str] = []

        # prompt_toolkit components (lazy-initialised in run())
        self._prompt_session: PromptSession[str] | None = None
        self._completer: WinxploitCompleter = WinxploitCompleter(self)

    # ------------------------------------------------------------------
    # Prompt generation
    # ------------------------------------------------------------------

    def get_prompt(self) -> str:
        """Generate a context-aware prompt string.

        Returns
        -------
        str
            ANSI-formatted prompt.  Examples::

                winxploit >
                winxploit escalate(potato/auto) >
                winxploit recon(profiler) >
        """
        base = self.config.get("console.prompt", "winxploit")

        if self.current_module is not None:
            module_name = self.current_module.name
            # Extract category and short name for the prompt
            parts = module_name.split("/")
            if len(parts) >= 2:
                category = parts[0]
                short_name = "/".join(parts[1:])
                module_display = f"{category}({short_name})"
            else:
                module_display = module_name
            return f"{base} {module_display} > "

        return f"{base} > "

    def get_prompt_tokens(self) -> list[tuple[str, str]]:
        """Generate ANSI-coloured prompt tokens for prompt_toolkit.

        Returns
        -------
        list[tuple[str, str]]
            List of ``(style, text)`` pairs.
        """
        base = self.config.get("console.prompt", "winxploit")

        if self.current_module is not None:
            module_name = self.current_module.name
            parts = module_name.split("/")
            if len(parts) >= 2:
                category = parts[0]
                short_name = "/".join(parts[1:])
                return [
                    ("class:prompt.base", f"{base} "),
                    ("class:prompt.module", f"{category}"),
                    ("class:prompt.paren", "("),
                    ("class:prompt.module_name", f"{short_name}"),
                    ("class:prompt.paren", ")"),
                    ("class:prompt.base", " > "),
                ]
            return [
                ("class:prompt.base", f"{base} "),
                ("class:prompt.module", module_name),
                ("class:prompt.base", " > "),
            ]

        return [
            ("class:prompt.base", f"{base} > "),
        ]

    # ------------------------------------------------------------------
    # Main console loop
    # ------------------------------------------------------------------

    async def run(self) -> None:
        """Main console loop -- read, parse, and execute commands.

        This method runs until the user types ``exit``/``quit`` or the
        :attr:`running` flag is set to ``False``.

        The loop handles:

        * ``KeyboardInterrupt`` (Ctrl+C) -- prints a message and continues.
        * ``EOFError`` (Ctrl+D) -- exits the console.
        * Empty input -- silently continues.
        * Unknown commands -- prints an error with suggestions.
        """
        self.running = True

        # Set up the prompt_toolkit session
        history_file = self.config.get(
            "console.history_file",
            str(Path.home() / ".winxploit" / "history"),
        )

        try:
            history_path = Path(history_file)
            history_path.parent.mkdir(parents=True, exist_ok=True)
            pt_history = FileHistory(str(history_path))
        except (OSError, PermissionError):
            logger.warning(
                "Cannot create history file at %s; using in-memory history.",
                history_file,
            )
            pt_history = InMemoryHistory()


        self._prompt_session = PromptSession(
            history=pt_history,
            completer=self._completer,
            auto_suggest=AutoSuggestFromHistory(),
            style=None,  # We use the formatted_text prompt directly
            enable_history_search=True,
            complete_while_typing=False,
        )

        # Show banner on startup
        if self.config.get("general.banner", True):
            await _safe_banner(self)

        while self.running:
            try:
                prompt_text = self.get_prompt()

                with patch_stdout():
                    line = await self._prompt_session.prompt_async(
                        prompt_text,
                    )

                line = line.strip()
                if not line:
                    continue

                # Record in local history
                self.command_history.append(line)

                await self.handle_command(line)

            except KeyboardInterrupt:
                # Ctrl+C: cancel current operation, don't exit
                self.output.console.print()
                self.output.warning("Interrupted. Type 'exit' to quit.")
                continue

            except EOFError:
                # Ctrl+D: exit
                self.output.console.print()
                self.running = False
                break

            except Exception as exc:
                logger.exception("Unhandled exception in console loop")
                self.output.error(f"Internal error: {exc}")

        self.output.status("Goodbye.")

    # ------------------------------------------------------------------
    # Command dispatch
    # ------------------------------------------------------------------

    async def handle_command(self, line: str) -> None:
        """Parse and dispatch a command line.

        Parameters
        ----------
        line:
            Raw command line entered by the user.  May contain shell-style
            quoting (handled by :func:`shlex.split`).
        """
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            self.output.error(f"Syntax error: {exc}")
            return

        if not tokens:
            return

        command = tokens[0].lower()
        args = tokens[1:]

        # Resolve alias
        canonical = ALIASES.get(command, command)

        # Special handling for 'options' alias -- inject 'options' as arg to 'show'
        if command == "options":
            canonical = "show"
            args = ["options"] + args

        handler = COMMANDS.get(canonical)
        if handler is None:
            self.output.error(f"Unknown command: {command}")
            # Suggest similar commands
            all_cmds = list(COMMANDS.keys()) + list(ALIASES.keys())
            suggestions = [
                c for c in all_cmds
                if command in c or c.startswith(command[:2])
            ]
            if suggestions:
                self.output.status("Did you mean:")
                for s in sorted(set(suggestions))[:5]:
                    self.output.console.print(f"  [cyan]{s}[/cyan]")
            return

        try:
            await handler.func(self, args)
        except WinxploitError as exc:
            self.output.error(str(exc))
        except asyncio.CancelledError:
            self.output.warning("Operation cancelled.")
        except Exception as exc:
            logger.exception(
                "Unhandled exception in command '%s'", canonical
            )
            self.output.error(f"Command '{canonical}' failed: {exc}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _safe_banner(console: WinxploitConsole) -> None:
    """Display the banner, catching any errors gracefully."""
    try:
        from winxploit.console.commands import cmd_banner

        await cmd_banner(console, [])
    except Exception:
        logger.debug("Banner display failed", exc_info=True)
