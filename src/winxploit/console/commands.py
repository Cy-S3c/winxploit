"""
winxploit.console.commands - Command Implementations
======================================================

Every user-facing command that can be typed at the ``winxploit >`` prompt
is implemented here as a standalone async function with the signature::

    async def cmd_<name>(console: WinxploitConsole, args: list[str]) -> None

The :data:`COMMANDS` registry maps canonical command names to their handler
and a short description.  :data:`ALIASES` maps alternative names (e.g.
``exploit`` -> ``run``).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from winxploit.core.exceptions import (
    ModuleExecutionError,
    ModuleLoadError,
    WorkspaceError,
)
from winxploit.credentials.credential import Credential, CredentialType

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from winxploit.console.console import WinxploitConsole

# Type alias for command handlers.
CommandHandlerFunc = Callable[["WinxploitConsole", list[str]], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class CommandHandler:
    """Bundles a command function with its help text."""

    func: CommandHandlerFunc
    description: str
    usage: str = ""


# =====================================================================
# Global commands
# =====================================================================


async def cmd_help(console: WinxploitConsole, args: list[str]) -> None:
    """Display help for all commands or a specific command."""
    if args:
        target = args[0].lower()
        # Resolve alias
        canonical = ALIASES.get(target, target)
        handler = COMMANDS.get(canonical)
        if handler is None:
            console.output.error(f"Unknown command: {target}")
            return
        console.output.console.print(f"[bold cyan]{canonical}[/bold cyan] -- {handler.description}")
        if handler.usage:
            console.output.console.print(f"  Usage: {handler.usage}")
        return

    # Build help dict from COMMANDS
    help_dict: dict[str, str] = {}
    for name, handler in COMMANDS.items():
        help_dict[name] = handler.description

    console.output.print_help(help_dict, title="Winxploit Commands")

    # Show aliases
    if ALIASES:
        alias_lines: list[str] = []
        for alias, canonical in sorted(ALIASES.items()):
            alias_lines.append(f"  {alias:<12} -> {canonical}")
        console.output.console.print("\n[bold]Aliases:[/bold]")
        for line in alias_lines:
            console.output.console.print(line)


async def cmd_banner(console: WinxploitConsole, args: list[str]) -> None:
    """Display the Winxploit banner."""
    module_count = len(console.module_loader) if console.module_loader else 0
    session_count = console.session_manager.count if console.session_manager else 0
    cred_count = len(await console.credential_store.list_all()) if console.credential_store else 0
    job_count = len(console.session_manager.job_manager.active_jobs()) if console.session_manager else 0
    workspace = console.workspace_manager.current_name if console.workspace_manager else "default"

    console.output.print_banner(
        module_count=module_count,
        session_count=session_count,
        credential_count=cred_count,
        job_count=job_count,
        workspace=workspace,
    )


async def cmd_use(console: WinxploitConsole, args: list[str]) -> None:
    """Select a module by path.  Usage: use <module_path>"""
    if not args:
        console.output.error("Usage: use <module_path>")
        return

    module_path = args[0]

    if console.module_loader is None:
        console.output.error("Module loader not initialised.")
        return

    try:
        mod_cls = console.module_loader.get(module_path)
    except ModuleLoadError:
        console.output.error(f"Module not found: {module_path}")
        # Suggest similar modules
        all_names = console.module_loader.all_names()
        suggestions = [n for n in all_names if module_path.lower() in n.lower()]
        if suggestions:
            console.output.status("Did you mean:")
            for s in suggestions[:5]:
                console.output.console.print(f"  [cyan]{s}[/cyan]")
        return

    # Instantiate the module
    instance = mod_cls()

    # Apply global options
    for opt_name, opt_value in console.global_options.items():
        try:
            instance.set_option(opt_name, opt_value)
        except KeyError:
            pass  # Module doesn't have this global option

    console.current_module = instance
    console.output.success(f"Using module: {module_path}")


async def cmd_back(console: WinxploitConsole, args: list[str]) -> None:
    """Deselect the current module and return to the base context."""
    if console.current_module is None:
        console.output.warning("No module selected.")
        return

    module_name = console.current_module.name
    console.current_module = None
    console.output.status(f"Deselected module: {module_name}")


async def cmd_search(console: WinxploitConsole, args: list[str]) -> None:
    """Search modules by keyword, category, or OPSEC rating.

    Usage:
        search <keyword>
        search -c <category>
        search -o <opsec_rating>
        search -r <reliability>
        search -a <author>
    """
    if not args:
        console.output.error(
            "Usage: search <keyword> | search -c <category> | "
            "search -o <opsec> | search -r <reliability> | search -a <author>"
        )
        return

    if console.module_loader is None:
        console.output.error("Module loader not initialised.")
        return

    kwargs: dict[str, str] = {}

    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-c" and i + 1 < len(args):
            kwargs["category"] = args[i + 1]
            i += 2
        elif arg == "-o" and i + 1 < len(args):
            kwargs["opsec_rating"] = args[i + 1]
            i += 2
        elif arg == "-r" and i + 1 < len(args):
            kwargs["reliability"] = args[i + 1]
            i += 2
        elif arg == "-a" and i + 1 < len(args):
            kwargs["author"] = args[i + 1]
            i += 2
        elif arg == "-k" and i + 1 < len(args):
            kwargs["keyword"] = args[i + 1]
            i += 2
        elif not arg.startswith("-"):
            kwargs["keyword"] = arg
            i += 1
        else:
            console.output.warning(f"Unknown search flag: {arg}")
            i += 1

    results = console.module_loader.search(**kwargs)
    console.output.print_search_results(results)


async def cmd_show(console: WinxploitConsole, args: list[str]) -> None:
    """Show various framework data.

    Usage:
        show options      -- current module options
        show modules      -- all loaded modules
        show sessions     -- active sessions
        show creds        -- stored credentials
        show hosts        -- known hosts
        show loot         -- collected loot
        show jobs         -- background jobs
        show workspaces   -- workspaces
    """
    if not args:
        console.output.error(
            "Usage: show <options|modules|sessions|creds|hosts|loot|jobs|workspaces>"
        )
        return

    subcmd = args[0].lower()

    match subcmd:
        case "options":
            if console.current_module is None:
                console.output.error("No module selected. Use 'use <module>' first.")
                return
            console.output.print_options(console.current_module)

        case "modules":
            if console.module_loader is None:
                console.output.error("Module loader not initialised.")
                return
            all_mods = console.module_loader.all_modules()
            console.output.print_search_results(all_mods)

        case "sessions":
            if console.session_manager is None:
                console.output.error("Session manager not initialised.")
                return
            sessions = console.session_manager.list_sessions()
            console.output.print_sessions(sessions)

        case "creds" | "credentials":
            if console.credential_store is None:
                console.output.error("Credential store not initialised.")
                return
            creds = await console.credential_store.list_all()
            console.output.print_credentials(creds)

        case "hosts":
            # Hosts come from the database
            console.output.warning(
                "Host listing requires database queries. "
                "Use 'hosts' command for full host management."
            )

        case "loot":
            console.output.warning(
                "Loot listing requires database queries. "
                "Use 'loot' command for full loot management."
            )

        case "jobs":
            if console.session_manager is None:
                console.output.error("Session manager not initialised.")
                return
            jobs = console.session_manager.job_manager.list_jobs()
            console.output.print_jobs(jobs)

        case "workspaces":
            if console.workspace_manager is None:
                console.output.error("Workspace manager not initialised.")
                return
            workspaces = console.workspace_manager.list_workspaces()
            current = console.workspace_manager.current_name
            console.output.print_workspaces(workspaces, current_name=current)

        case _:
            console.output.error(
                f"Unknown show target: {subcmd}. "
                "Try: options, modules, sessions, creds, hosts, loot, jobs, workspaces"
            )


async def cmd_set(console: WinxploitConsole, args: list[str]) -> None:
    """Set a module option.  Usage: set <OPTION> <value>"""
    if len(args) < 2:
        console.output.error("Usage: set <OPTION> <value>")
        return

    option_name = args[0]
    value = " ".join(args[1:])

    if console.current_module is None:
        console.output.error("No module selected. Use 'use <module>' first.")
        return

    try:
        console.current_module.set_option(option_name, value)
        resolved_name = console.current_module._resolve_option_name(option_name)
        console.output.success(f"{resolved_name} => {value}")
    except KeyError:
        console.output.error(
            f"Unknown option: {option_name}. "
            f"Use 'show options' to list available options."
        )


async def cmd_setg(console: WinxploitConsole, args: list[str]) -> None:
    """Set a global option that persists across modules.

    Usage: setg <OPTION> <value>
    """
    if len(args) < 2:
        console.output.error("Usage: setg <OPTION> <value>")
        return

    option_name = args[0].upper()
    value = " ".join(args[1:])

    console.global_options[option_name] = value
    console.output.success(f"Global: {option_name} => {value}")

    # Also apply to current module if it has this option
    if console.current_module is not None:
        with contextlib.suppress(KeyError):
            console.current_module.set_option(option_name, value)


async def cmd_unset(console: WinxploitConsole, args: list[str]) -> None:
    """Unset a module option.  Usage: unset <OPTION>"""
    if not args:
        console.output.error("Usage: unset <OPTION>")
        return

    option_name = args[0]

    if console.current_module is None:
        console.output.error("No module selected.")
        return

    try:
        resolved = console.current_module._resolve_option_name(option_name)
        opt = console.current_module.options[resolved]
        opt.current = opt.default
        console.output.success(
            f"{resolved} => {opt.default if opt.default is not None else '<unset>'}"
        )
    except KeyError:
        console.output.error(f"Unknown option: {option_name}")


async def cmd_run(console: WinxploitConsole, args: list[str]) -> None:
    """Execute the current module.

    Usage: run [SESSION_ID]
    Aliases: exploit, execute
    """
    if console.current_module is None:
        console.output.error("No module selected. Use 'use <module>' first.")
        return

    module = console.current_module

    # Validate options before running
    errors = module.validate_options()
    if errors:
        console.output.error("Option validation failed:")
        for err in errors:
            console.output.console.print(f"  [red]-[/red] {err}")
        return

    # Determine session
    session = None
    if args:
        try:
            session_id = int(args[0])
            if console.session_manager:
                session = console.session_manager.get(session_id)
                if session is None:
                    console.output.error(f"Session #{session_id} not found.")
                    return
        except ValueError:
            console.output.error(f"Invalid session ID: {args[0]}")
            return

    # Publish module start event
    if console.event_bus:
        await console.event_bus.publish(
            "module.started",
            data={"module": module.name},
            source="console",
        )

    console.output.status(f"Running module: {module.name}...")

    try:
        result = await module.run(session)  # type: ignore[arg-type]
        console.output.print_module_result(result)

        # ------------------------------------------------------------------
        # Ingest credentials and artifacts produced by the module
        # ------------------------------------------------------------------
        try:
            ingested = 0
            for ci in getattr(result, "credentials_found", None) or []:
                try:
                    cred_type = CredentialType(ci.cred_type)
                except ValueError:
                    logger.warning(
                        "cmd_run: unknown cred_type %r from module %s; defaulting to PLAINTEXT",
                        ci.cred_type,
                        module.name,
                    )
                    cred_type = CredentialType.PLAINTEXT
                cred = Credential(
                    type=cred_type,
                    domain=ci.domain,
                    username=ci.username,
                    value=ci.value,
                    source_module=ci.source or module.name,
                )
                await console.credential_store.add(cred)
                ingested += 1

            for art in getattr(result, "artifacts_created", None) or []:
                if console.event_bus:
                    await console.event_bus.publish(
                        "artifact.created",
                        data={
                            **art.to_dict(),
                            "module": module.name,
                            "session_id": (session.id if session else None),
                        },
                        source="console",
                    )

            if console.event_bus:
                await console.event_bus.publish(
                    "module.run",
                    data={
                        "module": module.name,
                        "success": result.success,
                        "output": (result.output or "")[:2000],
                        "session_id": (session.id if session else None),
                        "host": (session.host if session else None),
                    },
                    source="console",
                )

            if ingested:
                console.output.status(
                    f"Ingested {ingested} credential(s) into the store."
                )
        except Exception:
            logger.exception("cmd_run: error during result ingestion (continuing)")

        # Publish completion event
        if console.event_bus:
            await console.event_bus.publish(
                "module.completed",
                data={
                    "module": module.name,
                    "success": result.success,
                },
                source="console",
            )

    except ModuleExecutionError as exc:
        console.output.error(f"Module execution error: {exc}")
        if console.event_bus:
            await console.event_bus.publish(
                "module.failed",
                data={"module": module.name, "error": str(exc)},
                source="console",
            )

    except Exception as exc:
        console.output.error(f"Unexpected error: {exc}")
        if console.event_bus:
            await console.event_bus.publish(
                "module.failed",
                data={"module": module.name, "error": str(exc)},
                source="console",
            )


async def cmd_check(console: WinxploitConsole, args: list[str]) -> None:
    """Run the current module's check method.

    Usage: check [SESSION_ID]
    """
    if console.current_module is None:
        console.output.error("No module selected. Use 'use <module>' first.")
        return

    module = console.current_module

    # Determine session
    session = None
    if args:
        try:
            session_id = int(args[0])
            if console.session_manager:
                session = console.session_manager.get(session_id)
                if session is None:
                    console.output.error(f"Session #{session_id} not found.")
                    return
        except ValueError:
            console.output.error(f"Invalid session ID: {args[0]}")
            return

    console.output.status(f"Running check for: {module.name}...")

    try:
        result = await module.check(session)  # type: ignore[arg-type]
        console.output.print_check_result(result)
    except Exception as exc:
        console.output.error(f"Check failed: {exc}")


async def cmd_info(console: WinxploitConsole, args: list[str]) -> None:
    """Show detailed information about a module.

    Usage:
        info              -- info for currently selected module
        info <module>     -- info for a specific module
    """
    if args:
        module_path = args[0]
        if console.module_loader is None:
            console.output.error("Module loader not initialised.")
            return
        try:
            mod_cls = console.module_loader.get(module_path)
            instance = mod_cls()
            console.output.print_module_info(instance)
        except ModuleLoadError:
            console.output.error(f"Module not found: {module_path}")
        return

    if console.current_module is None:
        console.output.error("No module selected. Use 'use <module>' or 'info <module>'.")
        return

    console.output.print_module_info(console.current_module)


async def cmd_sessions(console: WinxploitConsole, args: list[str]) -> None:
    """List or interact with sessions.

    Usage:
        sessions                -- list all sessions
        sessions -i <id>        -- interact with session
        sessions -k <id>        -- kill session
        sessions -l             -- list active sessions only
        sessions reconnect <id> -- reconnect to a previous-run session
    """
    if console.session_manager is None:
        console.output.error("Session manager not initialised.")
        return

    if not args:
        sessions = console.session_manager.list_sessions()
        console.output.print_sessions(sessions)
        # Remind the operator if there are reconnectable sessions from a prior run.
        reconnectable = console.session_manager.list_reconnectable()
        if reconnectable:
            ids = ", ".join(str(d["db_id"]) for d in reconnectable)
            console.output.status(
                f"(previous-run sessions available: reconnect with "
                f"'sessions reconnect <id>'  --  ids: {ids})"
            )
        return

    flag = args[0].lower()

    if flag == "-i" and len(args) > 1:
        try:
            session_id = int(args[1])
            session = console.session_manager.get(session_id)
            if session is None:
                console.output.error(f"Session #{session_id} not found.")
                return
            console.output.success(f"Interacting with session #{session_id}...")
            await session.interactive_shell()
        except ValueError:
            console.output.error(f"Invalid session ID: {args[1]}")

    elif flag == "-k" and len(args) > 1:
        try:
            session_id = int(args[1])
            await console.session_manager.close_session(session_id)
            console.output.success(f"Session #{session_id} closed.")
        except (ValueError, KeyError) as exc:
            console.output.error(f"Failed to close session: {exc}")

    elif flag == "-l":
        from winxploit.session.session import SessionStatus

        sessions = console.session_manager.list_sessions(status=SessionStatus.ACTIVE)
        console.output.print_sessions(sessions)

    elif flag == "reconnect" and len(args) > 1:
        if console.credential_store is None:
            console.output.error("Credential store not initialised.")
            return
        try:
            db_id = int(args[1])
        except ValueError:
            console.output.error(f"Invalid session ID: {args[1]}")
            return
        try:
            session = await console.session_manager.reconnect(
                db_id,
                console.credential_store,
            )
            console.output.success(
                f"Reconnected to {session.host} as session #{session.id} "
                f"({session.transport_protocol.value})."
            )
        except KeyError as exc:
            console.output.error(f"Cannot reconnect: {exc}")
        except RuntimeError as exc:
            console.output.error(f"Reconnect failed: {exc}")
        except Exception as exc:
            logger.exception("Unexpected error during sessions reconnect")
            console.output.error(f"Unexpected error: {exc}")

    else:
        console.output.error(
            "Usage: sessions [-i <id> | -k <id> | -l | reconnect <id>]"
        )


async def cmd_session(console: WinxploitConsole, args: list[str]) -> None:
    """Interact with a specific session.

    Usage:
        session <id>                -- show session info
        session <id> exec <cmd>     -- execute command on session
        session <id> shell          -- drop into interactive shell
        session <id> info           -- show session details
        session <id> close          -- close session
    """
    if not args:
        console.output.error("Usage: session <id> [exec <cmd> | shell | info | close]")
        return

    if console.session_manager is None:
        console.output.error("Session manager not initialised.")
        return

    try:
        session_id = int(args[0])
    except ValueError:
        console.output.error(f"Invalid session ID: {args[0]}")
        return

    session = console.session_manager.get(session_id)
    if session is None:
        console.output.error(f"Session #{session_id} not found.")
        return

    if len(args) < 2:
        # Show session info
        console.output.console.print(f"\n[bold]Session #{session.id}[/bold]")
        console.output.console.print(f"  Host:      {session.host}")
        console.output.console.print(f"  Protocol:  {session.transport_protocol.value}")
        console.output.console.print(f"  User:      {session.user_context}")
        console.output.console.print(f"  Integrity: {session.integrity_level}")
        console.output.console.print(f"  Status:    {session.status.value}")
        console.output.console.print(f"  Created:   {session.created_at:%Y-%m-%d %H:%M:%S}")
        console.output.console.print(f"  Last Active: {session.last_active:%Y-%m-%d %H:%M:%S}")
        if session.privileges:
            console.output.console.print(f"  Privileges: {', '.join(session.privileges[:5])}")
        if session.tags:
            console.output.console.print(f"  Tags: {', '.join(session.tags)}")
        console.output.console.print()
        return

    subcmd = args[1].lower()

    match subcmd:
        case "exec":
            if len(args) < 3:
                console.output.error("Usage: session <id> exec <command>")
                return
            command = " ".join(args[2:])
            console.output.status(f"Executing on session #{session_id}: {command}")
            try:
                result = await session.execute(command)
                if result.stdout:
                    console.output.print_raw(result.stdout)
                if result.stderr:
                    console.output.warning(result.stderr)
            except Exception as exc:
                console.output.error(f"Execution failed: {exc}")

        case "shell":
            console.output.status(f"Dropping into shell on session #{session_id}...")
            await session.interactive_shell()

        case "info":
            await session.refresh_info()
            console.output.success(f"Session #{session_id} info refreshed.")
            console.output.console.print(f"  User: {session.user_context}")
            console.output.console.print(f"  Integrity: {session.integrity_level}")
            console.output.console.print(f"  Privileges: {len(session.privileges)}")
            if session.os_info:
                console.output.console.print(f"  OS: {session.os_info}")

        case "close":
            await console.session_manager.close_session(session_id)
            console.output.success(f"Session #{session_id} closed.")

        case "upload":
            if len(args) < 4:
                console.output.error("Usage: session <id> upload <local> <remote>")
                return
            ok = await session.upload(args[2], args[3])
            if ok:
                console.output.success("Upload completed.")
            else:
                console.output.error("Upload failed.")

        case "download":
            if len(args) < 4:
                console.output.error("Usage: session <id> download <remote> <local>")
                return
            ok = await session.download(args[2], args[3])
            if ok:
                console.output.success("Download completed.")
            else:
                console.output.error("Download failed.")

        case _:
            console.output.error(
                f"Unknown session sub-command: {subcmd}. "
                "Try: exec, shell, info, close, upload, download"
            )


async def cmd_creds(console: WinxploitConsole, args: list[str]) -> None:
    """List or search credentials.

    Usage:
        creds                         -- list all credentials
        creds search -u <user>        -- search by username
        creds search -d <domain>      -- search by domain
        creds add <domain> <user> <pass> -- manually add credential
    """
    if console.credential_store is None:
        console.output.error("Credential store not initialised.")
        return

    if not args:
        creds = await console.credential_store.list_all()
        console.output.print_credentials(creds)
        return

    subcmd = args[0].lower()

    if subcmd == "search":
        kwargs: dict[str, Any] = {}
        i = 1
        while i < len(args):
            flag = args[i]
            if flag == "-u" and i + 1 < len(args):
                kwargs["username"] = args[i + 1]
                i += 2
            elif flag == "-d" and i + 1 < len(args):
                kwargs["domain"] = args[i + 1]
                i += 2
            elif flag == "-t" and i + 1 < len(args):
                from winxploit.credentials.credential import CredentialType

                try:
                    kwargs["cred_type"] = CredentialType(args[i + 1])
                except ValueError:
                    console.output.error(f"Unknown credential type: {args[i + 1]}")
                    return
                i += 2
            else:
                i += 1

        results = await console.credential_store.search(**kwargs)
        console.output.print_credentials(results)

    elif subcmd == "add":
        if len(args) < 4:
            console.output.error("Usage: creds add <domain> <username> <password>")
            return
        from winxploit.credentials.credential import Credential, CredentialType

        cred = Credential(
            type=CredentialType.PLAINTEXT,
            domain=args[1],
            username=args[2],
            value=args[3],
            source_module="manual",
        )
        stored = await console.credential_store.add(cred)
        console.output.success(
            f"Credential added: {stored.domain}\\{stored.username} (id={stored.id})"
        )

    elif subcmd == "export":
        if len(args) < 2:
            console.output.error("Usage: creds export <filepath>")
            return
        count = await console.credential_store.export_to_file(args[1])
        console.output.success(f"Exported {count} credentials to {args[1]}")

    elif subcmd == "import":
        if len(args) < 2:
            console.output.error("Usage: creds import <filepath>")
            return
        imported = await console.credential_store.import_from_file(args[1])
        console.output.success(f"Imported {len(imported)} credentials from {args[1]}")

    elif subcmd == "delete":
        if len(args) < 2:
            console.output.error("Usage: creds delete <id>")
            return
        try:
            cred_id = int(args[1])
            deleted = await console.credential_store.delete(cred_id)
            if deleted:
                console.output.success(f"Credential #{cred_id} deleted.")
            else:
                console.output.error(f"Credential #{cred_id} not found.")
        except ValueError:
            console.output.error(f"Invalid credential ID: {args[1]}")

    else:
        console.output.error(
            "Usage: creds [search|add|export|import|delete]"
        )


async def cmd_hosts(console: WinxploitConsole, args: list[str]) -> None:
    """List or manage hosts.

    Usage:
        hosts               -- list all hosts
        hosts add <ip>      -- manually add a host
        hosts search <term> -- search hosts
    """
    # Host management requires database interaction
    console.output.warning("Host management operates through the database layer.")
    console.output.status(
        "Use 'show hosts' or the database repository directly for host queries."
    )


async def cmd_loot(console: WinxploitConsole, args: list[str]) -> None:
    """List loot items.

    Usage:
        loot                -- list all loot
    """
    console.output.warning("Loot management operates through the database layer.")
    console.output.status(
        "Use 'show loot' or the database repository directly for loot queries."
    )


async def cmd_workspace(console: WinxploitConsole, args: list[str]) -> None:
    """Workspace management.

    Usage:
        workspace                     -- show current workspace
        workspace list                -- list all workspaces
        workspace create <name>       -- create a new workspace
        workspace switch <name>       -- switch to a workspace
        workspace delete <name>       -- delete a workspace
        workspace rename <old> <new>  -- rename a workspace
    """
    if console.workspace_manager is None:
        console.output.error("Workspace manager not initialised.")
        return

    if not args:
        current = console.workspace_manager.current
        console.output.status(f"Current workspace: [bold]{current.name}[/bold]")
        if current.description:
            console.output.console.print(f"  Description: {current.description}")
        if current.target_range:
            console.output.console.print(f"  Targets: {current.target_range}")
        return

    subcmd = args[0].lower()

    match subcmd:
        case "list" | "ls":
            workspaces = console.workspace_manager.list_workspaces()
            current_name = console.workspace_manager.current_name
            console.output.print_workspaces(workspaces, current_name=current_name)

        case "create" | "add":
            if len(args) < 2:
                console.output.error("Usage: workspace create <name> [description]")
                return
            name = args[1]
            desc = " ".join(args[2:]) if len(args) > 2 else ""
            try:
                ws = console.workspace_manager.create(name, description=desc)
                console.output.success(f"Workspace '{ws.name}' created.")
            except WorkspaceError as exc:
                console.output.error(str(exc))

        case "switch" | "use":
            if len(args) < 2:
                console.output.error("Usage: workspace switch <name>")
                return
            name = args[1]
            try:
                ws = console.workspace_manager.switch(name)
                console.output.success(f"Switched to workspace: {ws.name}")
                if console.event_bus:
                    await console.event_bus.publish(
                        "workspace.switched",
                        data={"workspace": ws.name},
                        source="console",
                    )
            except WorkspaceError as exc:
                console.output.error(str(exc))

        case "delete" | "rm":
            if len(args) < 2:
                console.output.error("Usage: workspace delete <name>")
                return
            name = args[1]
            try:
                console.workspace_manager.delete(name)
                console.output.success(f"Workspace '{name}' deleted.")
            except WorkspaceError as exc:
                console.output.error(str(exc))

        case "rename":
            if len(args) < 3:
                console.output.error("Usage: workspace rename <old_name> <new_name>")
                return
            try:
                ws = console.workspace_manager.rename(args[1], args[2])
                console.output.success(f"Workspace renamed to: {ws.name}")
            except WorkspaceError as exc:
                console.output.error(str(exc))

        case _:
            console.output.error(
                f"Unknown workspace sub-command: {subcmd}. "
                "Try: list, create, switch, delete, rename"
            )


async def cmd_jobs(console: WinxploitConsole, args: list[str]) -> None:
    """List or manage background jobs.

    Usage:
        jobs              -- list all jobs
        jobs -k <id>      -- kill a specific job
        jobs -K           -- kill all jobs
    """
    if console.session_manager is None:
        console.output.error("Session manager not initialised.")
        return

    jm = console.session_manager.job_manager

    if not args:
        all_jobs = jm.list_jobs()
        console.output.print_jobs(all_jobs)
        return

    flag = args[0]

    if flag == "-k" and len(args) > 1:
        try:
            job_id = int(args[1])
            cancelled = await jm.cancel_job(job_id)
            if cancelled:
                console.output.success(f"Job #{job_id} cancelled.")
            else:
                console.output.error(f"Job #{job_id} not found.")
        except ValueError:
            console.output.error(f"Invalid job ID: {args[1]}")

    elif flag == "-K":
        await jm.shutdown()
        console.output.success("All jobs cancelled.")

    else:
        console.output.error("Usage: jobs [-k <id> | -K]")


async def cmd_history(console: WinxploitConsole, args: list[str]) -> None:
    """Show command history.

    Usage:
        history           -- show last 20 commands
        history <n>       -- show last n commands
        history clear     -- clear history
    """
    if args and args[0].lower() == "clear":
        console.command_history.clear()
        console.output.success("Command history cleared.")
        return

    limit = 20
    if args:
        try:
            limit = int(args[0])
        except ValueError:
            console.output.error(f"Invalid number: {args[0]}")
            return

    history = console.command_history[-limit:] if console.command_history else []
    if not history:
        console.output.warning("No command history.")
        return

    console.output.console.print("\n[bold]Command History:[/bold]")
    start = max(0, len(console.command_history) - limit)
    for i, cmd in enumerate(history, start=start + 1):
        console.output.console.print(f"  [dim]{i:4d}[/dim]  {cmd}")
    console.output.console.print()


async def cmd_exit(console: WinxploitConsole, args: list[str]) -> None:
    """Exit the Winxploit framework.

    Performs graceful cleanup of sessions, jobs, and database connections.
    """
    # Check for active sessions
    if console.session_manager and console.session_manager.active_sessions:
        active_count = len(console.session_manager.active_sessions)
        console.output.warning(
            f"There are {active_count} active session(s). "
            "They will be closed on exit."
        )

    # Check for active jobs
    if console.session_manager:
        active_jobs = console.session_manager.job_manager.active_jobs()
        if active_jobs:
            console.output.warning(
                f"There are {len(active_jobs)} active background job(s). "
                "They will be cancelled on exit."
            )

    console.output.status("Shutting down Winxploit...")
    console.running = False


# =====================================================================
# Command Registry
# =====================================================================

COMMANDS: dict[str, CommandHandler] = {
    "help": CommandHandler(
        func=cmd_help,
        description="Show help for all commands or a specific command",
        usage="help [command]",
    ),
    "banner": CommandHandler(
        func=cmd_banner,
        description="Display the framework banner",
        usage="banner",
    ),
    "use": CommandHandler(
        func=cmd_use,
        description="Select a module by path",
        usage="use <module_path>",
    ),
    "back": CommandHandler(
        func=cmd_back,
        description="Deselect the current module",
        usage="back",
    ),
    "search": CommandHandler(
        func=cmd_search,
        description="Search modules by keyword, category, or OPSEC rating",
        usage="search <keyword> | search -c <category> | search -o <opsec>",
    ),
    "show": CommandHandler(
        func=cmd_show,
        description="Show options, modules, sessions, creds, hosts, loot, jobs",
        usage="show <options|modules|sessions|creds|hosts|loot|jobs|workspaces>",
    ),
    "set": CommandHandler(
        func=cmd_set,
        description="Set a module option value",
        usage="set <OPTION> <value>",
    ),
    "setg": CommandHandler(
        func=cmd_setg,
        description="Set a global option (persists across modules)",
        usage="setg <OPTION> <value>",
    ),
    "unset": CommandHandler(
        func=cmd_unset,
        description="Unset a module option (revert to default)",
        usage="unset <OPTION>",
    ),
    "run": CommandHandler(
        func=cmd_run,
        description="Execute the current module",
        usage="run [SESSION_ID]",
    ),
    "check": CommandHandler(
        func=cmd_check,
        description="Run the current module's vulnerability check",
        usage="check [SESSION_ID]",
    ),
    "info": CommandHandler(
        func=cmd_info,
        description="Show detailed module information",
        usage="info [module_path]",
    ),
    "sessions": CommandHandler(
        func=cmd_sessions,
        description="List or interact with sessions",
        usage="sessions [-i <id> | -k <id> | -l]",
    ),
    "session": CommandHandler(
        func=cmd_session,
        description="Interact with a specific session",
        usage="session <id> [exec <cmd> | shell | info | close]",
    ),
    "creds": CommandHandler(
        func=cmd_creds,
        description="List, search, or manage credentials",
        usage="creds [search|add|export|import|delete] ...",
    ),
    "hosts": CommandHandler(
        func=cmd_hosts,
        description="List or manage discovered hosts",
        usage="hosts [add|search] ...",
    ),
    "loot": CommandHandler(
        func=cmd_loot,
        description="List collected loot items",
        usage="loot",
    ),
    "workspace": CommandHandler(
        func=cmd_workspace,
        description="Workspace management (list, create, switch, delete)",
        usage="workspace [list|create|switch|delete|rename] ...",
    ),
    "jobs": CommandHandler(
        func=cmd_jobs,
        description="List or manage background jobs",
        usage="jobs [-k <id> | -K]",
    ),
    "history": CommandHandler(
        func=cmd_history,
        description="Show or clear command history",
        usage="history [<n> | clear]",
    ),
    "exit": CommandHandler(
        func=cmd_exit,
        description="Exit the framework (with graceful cleanup)",
        usage="exit",
    ),
}

ALIASES: dict[str, str] = {
    "exploit": "run",
    "execute": "run",
    "quit": "exit",
    "?": "help",
    "options": "show",
    "reload": "use",
}
