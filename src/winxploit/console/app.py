"""
winxploit.console.app - Main Application Entry Point
=======================================================

Provides :class:`WinxploitApp`, the top-level orchestrator that wires
together every framework subsystem and boots the interactive console.

The ``winxploit`` CLI command (declared in ``pyproject.toml`` as
``winxploit = "winxploit.console.app:main"``) enters through :func:`main`,
which parses command-line arguments, constructs a :class:`WinxploitApp`,
and runs it inside an ``asyncio`` event loop.

Initialisation order
--------------------
1. Load configuration (``Config``).
2. Initialise the event bus (``EventBus``).
3. Initialise the workspace manager and switch to the target workspace.
4. Create the database engine and run schema migrations.
5. Load built-in and custom modules (``ModuleLoader``).
6. Boot the session manager (``SessionManager``).
7. Boot the credential store (``CredentialStore``).
8. Construct and start the console (``WinxploitConsole``).

Shutdown order
--------------
Reverse of the above: console stops, sessions close, database disposes,
event bus clears.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from winxploit.console.console import WinxploitConsole
from winxploit.console.output import ConsoleOutput
from winxploit.core.config import Config
from winxploit.core.event_bus import EventBus
from winxploit.core.exceptions import WinxploitError
from winxploit.core.module_loader import ModuleLoader
from winxploit.core.workspace import WorkspaceManager
from winxploit.core.state_recorder import EngagementRecorder
from winxploit.credentials.store import CredentialStore
from winxploit.database.engine import DatabaseEngine
from winxploit.session.manager import SessionManager

logger = logging.getLogger("winxploit.app")


class WinxploitApp:
    """Main application orchestrator.

    Initialises all framework components in the correct dependency order
    and launches the interactive console loop.

    Parameters
    ----------
    workspace:
        Name of the workspace to activate at startup.  Defaults to
        ``"default"`` which is auto-created if it does not exist.
    config_path:
        Override the default ``~/.winxploit/config.yaml`` location.
    """

    def __init__(
        self,
        workspace: str = "default",
        config_path: str | None = None,
    ) -> None:
        self._workspace_name: str = workspace
        self._config_path: str | None = config_path

        # Subsystems (populated during initialize())
        self.config: Config = Config(config_path=config_path)
        self.event_bus: EventBus = EventBus()
        self.db: DatabaseEngine | None = None
        self.module_loader: ModuleLoader = ModuleLoader()
        self.session_manager: SessionManager = SessionManager(event_bus=self.event_bus)
        self.credential_store: CredentialStore = CredentialStore(event_bus=self.event_bus)
        self.workspace_manager: WorkspaceManager = WorkspaceManager()
        self.recorder: EngagementRecorder | None = None
        self.console: WinxploitConsole | None = None
        self.output: ConsoleOutput = ConsoleOutput()

        self._initialised: bool = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Initialise all framework components in the correct order.

        This method is idempotent; calling it more than once is a no-op.

        Raises
        ------
        WinxploitError
            If a critical subsystem fails to initialise.
        """
        if self._initialised:
            return

        logger.info("Initialising Winxploit framework...")

        # 1. Configuration
        try:
            self.config.load()
            logger.info("Configuration loaded.")
        except WinxploitError as exc:
            logger.warning("Config load issue (continuing with defaults): %s", exc)

        # 2. Event bus (already constructed; nothing more needed)
        logger.info("Event bus ready (subscriptions=%d).", self.event_bus.subscription_count)

        # 3. Workspace manager -- switch to target workspace
        try:
            if not self.workspace_manager.exists(self._workspace_name):
                self.workspace_manager.create(
                    self._workspace_name,
                    description=f"Workspace '{self._workspace_name}'",
                )
            self.workspace_manager.switch(self._workspace_name)
            logger.info("Workspace '%s' activated.", self._workspace_name)
        except WinxploitError as exc:
            logger.warning("Workspace issue: %s", exc)

        # 4. Database engine
        try:
            db_path = self.workspace_manager.current_db_path
            self.db = DatabaseEngine.from_sqlite(db_path)
            await self.db.init()
            logger.info("Database initialised: %s", db_path)
            # Wire session manager to DB and install engagement recorder
            self.session_manager.set_db(self.db)
            self.recorder = EngagementRecorder(self.db, self.event_bus)
            self.recorder.install()
            logger.info("EngagementRecorder installed.")
        except Exception as exc:
            logger.warning(
                "Database initialisation failed (continuing without DB): %s", exc
            )
            self.db = None

        # 4b. Warm-reload persisted credentials from workspace DB so a
        #     restarted framework resumes with its full harvest immediately.
        if self.db is not None:
            try:
                loaded = await self.credential_store.load_from_db(self.db)
                logger.info("Warm-loaded %d credential(s) from workspace DB.", loaded)
            except Exception as exc:
                logger.warning(
                    "Credential warm-reload failed (continuing without reload): %s", exc
                )

        # 4c. Restore reconnectable sessions from the previous run.  Must
        #     happen after credential warm-reload (4b) so that credentials
        #     are already in the store when the operator later calls reconnect.
        if self.db is not None:
            try:
                reconn = await self.session_manager.restore_from_db(
                    self.db, self.credential_store
                )
                if reconn:
                    logger.info(
                        "Found %d session(s) from previous run available for reconnect.",
                        len(reconn),
                    )
                    ids = ", ".join(str(d["db_id"]) for d in reconn)
                    self.output.status(
                        f"[*] {len(reconn)} session(s) from a previous run can be "
                        f"reconnected via 'sessions reconnect <id>'  (ids: {ids})."
                    )
            except Exception as exc:
                logger.warning(
                    "Session restore scan failed (continuing without prior sessions): %s",
                    exc,
                )

        # 5. Module loader -- discover built-in and custom modules
        try:
            builtin_count = self.module_loader.load_builtin_modules()
            custom_count = self.module_loader.load_custom_modules()
            total = builtin_count + custom_count
            logger.info("Loaded %d modules (%d built-in, %d custom).", total, builtin_count, custom_count)
        except Exception as exc:
            logger.warning("Module loading issue: %s", exc)

        # 6. Session manager (already constructed with defaults)
        self.session_manager.start_health_checks()
        logger.info("Session manager started with health checks.")

        # 7. Credential store (already constructed empty)
        logger.info("Credential store ready.")

        # 8. Build the console
        colour = bool(self.config.get("general.colour", True))
        self.output = ConsoleOutput(colour=colour)

        self.console = WinxploitConsole(
            config=self.config,
            event_bus=self.event_bus,
            module_loader=self.module_loader,
            session_manager=self.session_manager,
            credential_store=self.credential_store,
            workspace_manager=self.workspace_manager,
            db=self.db,
            output=self.output,
        )

        self._initialised = True
        logger.info("Winxploit framework initialised successfully.")

        # Publish init event
        await self.event_bus.publish(
            "framework.initialized",
            data={
                "workspace": self._workspace_name,
                "modules": len(self.module_loader),
            },
            source="app",
        )

    async def shutdown(self) -> None:
        """Graceful shutdown of all framework components.

        Shutdown order is the reverse of initialisation to ensure no
        subsystem references a component that has already been torn down.
        """
        logger.info("Shutting down Winxploit framework...")

        # 1. Session manager (closes sessions, stops health checks, cancels jobs).
        #    This publishes session.closed events, so the recorder must still be
        #    subscribed here to persist them.
        try:
            await self.session_manager.shutdown()
            logger.info("Session manager shut down.")
        except Exception as exc:
            logger.warning("Session manager shutdown error: %s", exc)

        # 1b. Uninstall the engagement recorder BEFORE the DB is disposed, so no
        #     handler writes to a closed session.
        if self.recorder is not None:
            try:
                self.recorder.uninstall()
                logger.info("Engagement recorder uninstalled.")
            except Exception as exc:
                logger.warning("Recorder uninstall error: %s", exc)

        # 2. Database engine
        if self.db is not None:
            try:
                await self.db.close()
                logger.info("Database engine disposed.")
            except Exception as exc:
                logger.warning("Database shutdown error: %s", exc)

        # 3. Event bus -- clear all subscriptions
        cleared = self.event_bus.unsubscribe_all()
        logger.info("Event bus cleared (%d subscriptions removed).", cleared)

        # 4. Publish shutdown event (no-op since subscribers are cleared,
        #    but useful if external listeners hold references).
        logger.info("Winxploit framework shut down cleanly.")

    async def run(self) -> None:
        """Initialise the framework and start the interactive console loop.

        This is the primary entry point for the application lifecycle:
        ``init -> console loop -> shutdown``.
        """
        try:
            await self.initialize()
        except Exception as exc:
            self.output.error(f"Fatal: framework initialisation failed: {exc}")
            logger.exception("Framework initialisation failed")
            return

        if self.console is None:
            self.output.error("Fatal: console was not created during initialisation.")
            return

        try:
            await self.console.run()
        except Exception as exc:
            logger.exception("Console loop crashed")
            self.output.error(f"Console error: {exc}")
        finally:
            await self.shutdown()

    # ------------------------------------------------------------------
    # Dunder
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<WinxploitApp workspace={self._workspace_name!r} "
            f"initialised={self._initialised}>"
        )


# =====================================================================
# CLI entry point
# =====================================================================


def _build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the ``winxploit`` CLI command.

    Returns
    -------
    argparse.ArgumentParser
        Configured parser.
    """
    parser = argparse.ArgumentParser(
        prog="winxploit",
        description=(
            "Winxploit - Windows Privilege Escalation Framework. "
            "An interactive console for discovering and exploiting "
            "privilege escalation vectors on Windows targets."
        ),
    )
    parser.add_argument(
        "-w",
        "--workspace",
        default="default",
        help="Workspace to activate at startup (default: 'default')",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        dest="config_path",
        help="Path to config.yaml (default: ~/.winxploit/config.yaml)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help="Suppress the startup banner",
    )
    parser.add_argument(
        "--no-colour",
        "--no-color",
        action="store_true",
        default=False,
        dest="no_colour",
        help="Disable coloured output",
    )
    parser.add_argument(
        "-x",
        "--execute",
        default=None,
        metavar="COMMAND",
        help="Execute a single command and exit",
    )
    parser.add_argument(
        "-r",
        "--resource",
        default=None,
        metavar="FILE",
        help="Execute commands from a resource script file",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase logging verbosity (-v for DEBUG)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="Winxploit 0.1.0",
    )
    return parser


def _configure_logging(verbosity: int) -> None:
    """Set up framework-wide logging based on CLI verbosity.

    Parameters
    ----------
    verbosity:
        0 = WARNING, 1 = INFO, 2+ = DEBUG.
    """
    level_map = {0: logging.WARNING, 1: logging.INFO}
    level = level_map.get(verbosity, logging.DEBUG)

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    # Suppress noisy third-party loggers
    for noisy in ("asyncio", "sqlalchemy.engine", "urllib3", "paramiko"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


async def _run_single_command(app: WinxploitApp, command: str) -> None:
    """Execute a single command non-interactively, then shutdown.

    Parameters
    ----------
    app:
        Initialised application instance.
    command:
        Command line to execute.
    """
    await app.initialize()
    if app.console is not None:
        await app.console.handle_command(command)
    await app.shutdown()


async def _run_resource_script(app: WinxploitApp, filepath: str) -> None:
    """Execute commands from a resource script file, then shutdown.

    Parameters
    ----------
    app:
        Initialised application instance.
    filepath:
        Path to the resource script (one command per line).
    """
    from pathlib import Path

    path = Path(filepath)
    if not path.is_file():
        app.output.error(f"Resource script not found: {filepath}")
        return

    commands = path.read_text(encoding="utf-8").splitlines()

    await app.initialize()
    if app.console is not None:
        for line in commands:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            app.output.status(f">> {line}")
            await app.console.handle_command(line)
    await app.shutdown()


def main() -> None:
    """CLI entry point called by the ``winxploit`` console script.

    Parses command-line arguments, constructs a :class:`WinxploitApp`,
    and runs it inside an asyncio event loop.  Handles ``KeyboardInterrupt``
    and ``SystemExit`` gracefully.
    """
    parser = _build_parser()
    args = parser.parse_args()

    _configure_logging(args.verbose)

    # Apply --quiet and --no-colour as config overrides
    app = WinxploitApp(
        workspace=args.workspace,
        config_path=args.config_path,
    )

    if args.quiet:
        app.config.set("general.banner", False)
    if args.no_colour:
        app.config.set("general.colour", False)

    try:
        if args.execute:
            asyncio.run(_run_single_command(app, args.execute))
        elif args.resource:
            asyncio.run(_run_resource_script(app, args.resource))
        else:
            asyncio.run(app.run())
    except KeyboardInterrupt:
        # Final Ctrl+C during shutdown
        print("\n[*] Interrupted. Exiting.")
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as exc:
        logger.exception("Fatal error")
        print(f"\n[-] Fatal error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
