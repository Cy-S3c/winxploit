"""
winxploit.console - Interactive Console Package
=================================================

Provides the Metasploit-style interactive console for the Winxploit
Windows Privilege Escalation Framework.

Main entry points:

* :class:`WinxploitApp` -- orchestrator that boots all subsystems and
  launches the console.
* :class:`WinxploitConsole` -- the interactive REPL with tab-completion
  and rich output.
* :func:`main` -- CLI entry point wired to the ``winxploit`` command via
  ``pyproject.toml``'s ``[project.scripts]``.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.console.app import WinxploitApp, main
from winxploit.console.console import WinxploitConsole
from winxploit.console.output import ConsoleOutput

__all__: list[str] = [
    "WinxploitApp",
    "WinxploitConsole",
    "ConsoleOutput",
    "main",
]
