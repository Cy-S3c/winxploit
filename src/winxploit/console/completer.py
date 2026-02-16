"""
winxploit.console.completer - Context-Aware Tab Completion
============================================================

Provides :class:`WinxploitCompleter`, a ``prompt_toolkit`` completer that
offers intelligent, context-sensitive completions for every part of the
Winxploit console workflow.

Completions adapt to the current command token position:

* **Position 0** (command name):  all known commands and aliases.
* **Position 1+** (arguments):   depends on the command:

  - ``use <module>``      -- module paths with ``/`` tree navigation.
  - ``set <option>``      -- option names for the active module.
  - ``set <opt> <value>`` -- known enum/choice values for that option.
  - ``show <what>``       -- ``options``, ``modules``, ``sessions``, etc.
  - ``workspace <sub>``   -- ``list``, ``create``, ``switch``, ``delete``.
  - ``session <id>``      -- active session IDs.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from prompt_toolkit.completion import CompleteEvent, Completer, Completion
from prompt_toolkit.document import Document

if TYPE_CHECKING:
    from winxploit.console.console import WinxploitConsole


class WinxploitCompleter(Completer):
    """Context-aware tab completer for the Winxploit interactive console.

    The completer holds a reference to the live :class:`WinxploitConsole`
    instance so it can inspect:

    * The command registry (available commands and aliases).
    * The module loader (available module paths for ``use``).
    * The currently selected module (option names and enum choices).
    * The session manager (session IDs).
    * The workspace manager (workspace names).

    Parameters
    ----------
    console:
        The active :class:`WinxploitConsole` instance.
    """

    def __init__(self, console: WinxploitConsole) -> None:
        self._console: WinxploitConsole = console

    # ------------------------------------------------------------------
    # prompt_toolkit interface
    # ------------------------------------------------------------------

    def get_completions(
        self,
        document: Document,
        complete_event: CompleteEvent,
    ) -> Iterable[Completion]:
        """Yield completions for the current document state.

        Parameters
        ----------
        document:
            The current input state from ``prompt_toolkit``.
        complete_event:
            Metadata about the completion trigger.

        Yields
        ------
        Completion
            Zero or more completion candidates.
        """
        text = document.text_before_cursor.lstrip()
        parts = text.split()

        # Still typing the command name (or line is empty)
        if len(parts) == 0 or (len(parts) == 1 and not text.endswith(" ")):
            word = parts[0] if parts else ""
            yield from self._complete_command(word)
            return

        # Command is known; complete its arguments
        command = parts[0].lower()
        # Resolve aliases
        from winxploit.console.commands import ALIASES

        command = ALIASES.get(command, command)

        # Determine which argument we are on
        if text.endswith(" "):
            # User typed space; we are completing the NEXT argument
            arg_index = len(parts)
            current_word = ""
        else:
            arg_index = len(parts) - 1
            current_word = parts[-1]

        yield from self._complete_argument(command, arg_index, current_word, parts)

    # ------------------------------------------------------------------
    # Command name completion
    # ------------------------------------------------------------------

    def _complete_command(self, word: str) -> Iterable[Completion]:
        """Yield matching command names and aliases."""
        from winxploit.console.commands import ALIASES, COMMANDS

        candidates: set[str] = set(COMMANDS.keys()) | set(ALIASES.keys())
        word_lower = word.lower()
        for name in sorted(candidates):
            if name.startswith(word_lower):
                yield Completion(name, start_position=-len(word))

    # ------------------------------------------------------------------
    # Argument completion (dispatcher)
    # ------------------------------------------------------------------

    def _complete_argument(
        self,
        command: str,
        arg_index: int,
        current_word: str,
        parts: list[str],
    ) -> Iterable[Completion]:
        """Dispatch argument completion based on command."""
        match command:
            case "use" | "info":
                if arg_index == 1:
                    yield from self._complete_module_path(current_word)
            case "set" | "setg":
                if arg_index == 1:
                    yield from self._complete_option_name(current_word)
                elif arg_index == 2 and len(parts) >= 2:
                    option_name = parts[1]
                    yield from self._complete_option_value(option_name, current_word)
            case "unset":
                if arg_index == 1:
                    yield from self._complete_option_name(current_word)
            case "show":
                if arg_index == 1:
                    yield from self._complete_show_subcommand(current_word)
            case "workspace":
                if arg_index == 1:
                    yield from self._complete_workspace_subcommand(current_word)
                elif arg_index == 2:
                    sub = parts[1].lower() if len(parts) > 1 else ""
                    if sub in ("switch", "delete", "rename"):
                        yield from self._complete_workspace_name(current_word)
            case "session":
                if arg_index == 1:
                    yield from self._complete_session_id(current_word)
                elif arg_index == 2:
                    yield from self._complete_session_subcommand(current_word)
            case "sessions":
                if arg_index == 1:
                    yield from self._filter_completions(
                        ["-i", "-k", "-l"],
                        current_word,
                    )
            case "search":
                if arg_index == 1:
                    # Offer search flags
                    yield from self._filter_completions(
                        ["-k", "-c", "-o", "-r", "-a"],
                        current_word,
                    )
                elif arg_index == 2:
                    flag = parts[1] if len(parts) > 1 else ""
                    if flag == "-c":
                        yield from self._complete_category(current_word)
                    elif flag == "-o":
                        yield from self._complete_opsec_rating(current_word)
            case "creds":
                if arg_index == 1:
                    yield from self._filter_completions(
                        ["add", "delete", "search", "export", "import"],
                        current_word,
                    )
            case "hosts":
                if arg_index == 1:
                    yield from self._filter_completions(
                        ["add", "delete", "search"],
                        current_word,
                    )
            case "jobs":
                if arg_index == 1:
                    yield from self._filter_completions(
                        ["-k", "-K"],
                        current_word,
                    )
            case _:
                pass  # No argument completions for unknown commands

    # ------------------------------------------------------------------
    # Module path completion (with / separator, tree-style)
    # ------------------------------------------------------------------

    def _complete_module_path(self, word: str) -> Iterable[Completion]:
        """Yield module names matching a partial path."""
        loader = self._console.module_loader
        if loader is None:
            return

        all_names = loader.all_names()
        word_lower = word.lower()

        # If the word contains a /, also suggest deeper paths
        # First, yield exact prefix matches
        seen_prefixes: set[str] = set()
        for name in all_names:
            if name.lower().startswith(word_lower):
                yield Completion(name, start_position=-len(word))

            # Also suggest intermediate path segments for tree-style browsing
            # e.g. if user types "esc" suggest "escalate/" as a prefix
            if "/" in name:
                parts = name.split("/")
                for depth in range(1, len(parts)):
                    prefix = "/".join(parts[:depth]) + "/"
                    if (
                        prefix.lower().startswith(word_lower)
                        and prefix not in seen_prefixes
                    ):
                        seen_prefixes.add(prefix)
                        yield Completion(prefix, start_position=-len(word))

    # ------------------------------------------------------------------
    # Option name completion
    # ------------------------------------------------------------------

    def _complete_option_name(self, word: str) -> Iterable[Completion]:
        """Yield option names from the currently selected module."""
        module = self._console.current_module
        if module is None:
            return

        word_upper = word.upper()
        for opt_name in sorted(module.options.keys()):
            if opt_name.upper().startswith(word_upper):
                yield Completion(opt_name, start_position=-len(word))

    # ------------------------------------------------------------------
    # Option value completion
    # ------------------------------------------------------------------

    def _complete_option_value(
        self,
        option_name: str,
        word: str,
    ) -> Iterable[Completion]:
        """Yield known values for a module option (enums, booleans)."""
        module = self._console.current_module
        if module is None:
            return

        # Resolve option name (case-insensitive)
        opt = None
        for key, val in module.options.items():
            if key.upper() == option_name.upper():
                opt = val
                break
        if opt is None:
            return

        candidates: list[str] = []

        # Enum choices
        if opt.choices:
            candidates.extend(opt.choices)

        # Boolean options
        from winxploit.core.module_base import OptionType

        if opt.option_type == OptionType.BOOLEAN:
            candidates.extend(["true", "false"])

        word_lower = word.lower()
        for val in candidates:
            if val.lower().startswith(word_lower):
                yield Completion(val, start_position=-len(word))

    # ------------------------------------------------------------------
    # "show" subcommands
    # ------------------------------------------------------------------

    def _complete_show_subcommand(self, word: str) -> Iterable[Completion]:
        """Yield 'show' sub-commands."""
        subs = [
            "options",
            "modules",
            "sessions",
            "creds",
            "hosts",
            "loot",
            "jobs",
            "workspaces",
        ]
        yield from self._filter_completions(subs, word)

    # ------------------------------------------------------------------
    # "workspace" subcommands
    # ------------------------------------------------------------------

    def _complete_workspace_subcommand(self, word: str) -> Iterable[Completion]:
        """Yield 'workspace' sub-commands."""
        subs = ["list", "create", "switch", "delete", "rename"]
        yield from self._filter_completions(subs, word)

    def _complete_workspace_name(self, word: str) -> Iterable[Completion]:
        """Yield existing workspace names."""
        ws_mgr = self._console.workspace_manager
        if ws_mgr is None:
            return

        try:
            workspaces = ws_mgr.list_workspaces()
        except Exception:
            return

        word_lower = word.lower()
        for ws in workspaces:
            if ws.name.lower().startswith(word_lower):
                yield Completion(ws.name, start_position=-len(word))

    # ------------------------------------------------------------------
    # Session ID completion
    # ------------------------------------------------------------------

    def _complete_session_id(self, word: str) -> Iterable[Completion]:
        """Yield active session IDs as completion candidates."""
        sess_mgr = self._console.session_manager
        if sess_mgr is None:
            return

        for session in sess_mgr.list_sessions():
            sid_str = str(session.id)
            if sid_str.startswith(word):
                display = f"{sid_str} ({session.host} - {session.user_context})"
                yield Completion(
                    sid_str,
                    start_position=-len(word),
                    display=display,
                )

    def _complete_session_subcommand(self, word: str) -> Iterable[Completion]:
        """Yield session interaction sub-commands."""
        subs = ["exec", "shell", "upload", "download", "info", "close"]
        yield from self._filter_completions(subs, word)

    # ------------------------------------------------------------------
    # Category and OPSEC completion (for search)
    # ------------------------------------------------------------------

    def _complete_category(self, word: str) -> Iterable[Completion]:
        """Yield module categories."""
        loader = self._console.module_loader
        if loader is None:
            return

        word_lower = word.lower()
        for cat in loader.categories():
            if cat.lower().startswith(word_lower):
                yield Completion(cat, start_position=-len(word))

    def _complete_opsec_rating(self, word: str) -> Iterable[Completion]:
        """Yield known OPSEC ratings."""
        ratings = ["stealth", "low", "medium", "high", "loud"]
        yield from self._filter_completions(ratings, word)

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @staticmethod
    def _filter_completions(
        candidates: list[str],
        word: str,
    ) -> Iterable[Completion]:
        """Yield candidates that start with *word* (case-insensitive)."""
        word_lower = word.lower()
        for candidate in sorted(candidates):
            if candidate.lower().startswith(word_lower):
                yield Completion(candidate, start_position=-len(word))
