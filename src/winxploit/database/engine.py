"""
winxploit.database.engine - Async Database Engine Management
=============================================================

Provides the :class:`DatabaseEngine` facade that:

* Creates an async SQLAlchemy engine (SQLite via ``aiosqlite`` or PostgreSQL
  via ``asyncpg``).
* Exposes an ``async_sessionmaker`` for unit-of-work patterns.
* Initialises the schema (``create_all``).
* Is Alembic-ready (the :attr:`metadata` object can be passed to Alembic
  ``env.py``).

Usage::

    from winxploit.database.engine import DatabaseEngine

    db = DatabaseEngine.from_config(config)
    await db.init()

    async with db.session() as sess:
        sess.add(Host(ip="10.0.0.1"))
        await sess.commit()

    await db.close()
"""

from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from sqlalchemy import event as sa_event
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from winxploit.core.exceptions import DatabaseError
from winxploit.database.models import Base

logger = logging.getLogger("winxploit.database.engine")


class DatabaseEngine:
    """Manages an async SQLAlchemy engine and session factory.

    Instantiate via the classmethods :meth:`from_sqlite` or
    :meth:`from_postgresql`, or use the generic :meth:`from_config` which
    reads the ``database`` section of a :class:`~winxploit.core.config.Config`.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine: AsyncEngine = engine
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
        self._initialised: bool = False

    # -- Factory classmethods ------------------------------------------------

    @classmethod
    def from_sqlite(
        cls,
        db_path: str | Path,
        *,
        echo: bool = False,
    ) -> DatabaseEngine:
        """Create an engine backed by an SQLite file.

        Args:
            db_path: Filesystem path for the ``.db`` file.  Parent directories
                     are created automatically.
            echo:    If ``True``, log all SQL statements.
        """
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite+aiosqlite:///{path}"
        engine = create_async_engine(url, echo=echo)

        # Enable WAL mode and foreign keys for SQLite for better concurrency.
        @sa_event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragma(dbapi_conn: Any, _rec: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

        logger.info("SQLite engine created: %s", url)
        return cls(engine)

    @classmethod
    def from_postgresql(
        cls,
        url: str,
        *,
        pool_size: int = 5,
        max_overflow: int = 10,
        echo: bool = False,
    ) -> DatabaseEngine:
        """Create an engine backed by a PostgreSQL server.

        Args:
            url:          An ``asyncpg`` connection URL, e.g.
                          ``postgresql+asyncpg://user:pass@host/dbname``.
            pool_size:    Core pool size.
            max_overflow: Connections above pool_size that may be created.
            echo:         If ``True``, log all SQL statements.
        """
        engine = create_async_engine(
            url,
            echo=echo,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_pre_ping=True,
        )
        logger.info("PostgreSQL engine created: %s", _redact_url(url))
        return cls(engine)

    @classmethod
    def from_config(cls, config: Any) -> DatabaseEngine:
        """Create an engine from the ``database`` config section.

        Expects the config object to expose a ``.get(key, default)`` method
        (see :class:`~winxploit.core.config.Config`).

        The ``database.backend`` value selects the driver:

        * ``"sqlite"`` (default): uses ``database.sqlite_dir`` plus the
          workspace name.
        * ``"postgresql"``: uses ``database.postgresql_url``.
        """
        backend: str = config.get("database.backend", "sqlite")
        echo: bool = config.get("database.echo_sql", False)

        match backend:
            case "sqlite":
                sqlite_dir = config.get(
                    "database.sqlite_dir", "~/.winxploit/workspaces"
                )
                # When called from workspace-aware code the db_path is already
                # absolute; fall back to a sensible default.
                workspace = config.get("general.default_workspace", "default")
                db_path = Path(sqlite_dir).expanduser() / workspace / f"{workspace}.db"
                return cls.from_sqlite(db_path, echo=echo)
            case "postgresql":
                url = config.get(
                    "database.postgresql_url",
                    "postgresql+asyncpg://winxploit:winxploit@localhost:5432/winxploit",
                )
                pool_size = config.get("database.pool_size", 5)
                max_overflow = config.get("database.max_overflow", 10)
                return cls.from_postgresql(
                    url, pool_size=pool_size, max_overflow=max_overflow, echo=echo
                )
            case _:
                raise DatabaseError(
                    f"Unsupported database backend: {backend!r}",
                    details="Supported backends: sqlite, postgresql",
                )

    # -- Lifecycle -----------------------------------------------------------

    async def init(self) -> None:
        """Create all tables if they do not exist.

        This is idempotent and safe to call on every startup.
        """
        try:
            async with self._engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            self._initialised = True
            logger.info("Database schema initialised (create_all)")
        except Exception as exc:
            raise DatabaseError(
                "Failed to initialise database schema",
                details=str(exc),
            ) from exc

    async def close(self) -> None:
        """Dispose of the engine and release all pooled connections."""
        await self._engine.dispose()
        logger.info("Database engine disposed")

    async def health_check(self) -> bool:
        """Execute a trivial query to verify connectivity.

        Returns:
            ``True`` if the database is reachable.
        """
        try:
            async with self._engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception:
            logger.exception("Database health check failed")
            return False

    # -- Session access ------------------------------------------------------

    def session(self) -> AsyncSession:
        """Return a new :class:`AsyncSession`.

        Intended for use as an async context manager::

            async with db.session() as sess:
                result = await sess.execute(select(Host))
        """
        return self._session_factory()

    async def scoped_session(self) -> AsyncGenerator[AsyncSession, None]:
        """Yield an :class:`AsyncSession` that auto-commits on success and
        rolls back on failure.

        Usage::

            async for sess in db.scoped_session():
                sess.add(Host(ip="10.0.0.1"))
        """
        async with self._session_factory() as sess:
            try:
                yield sess
                await sess.commit()
            except Exception:
                await sess.rollback()
                raise

    # -- Properties / metadata -----------------------------------------------

    @property
    def engine(self) -> AsyncEngine:
        """The underlying :class:`AsyncEngine`."""
        return self._engine

    @property
    def metadata(self):
        """Shortcut to the ORM metadata (for Alembic integration)."""
        return Base.metadata

    @property
    def is_initialised(self) -> bool:
        """Whether :meth:`init` has been called successfully."""
        return self._initialised

    def __repr__(self) -> str:
        return f"<DatabaseEngine url={_redact_url(str(self._engine.url))} init={self._initialised}>"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _redact_url(url: str) -> str:
    """Replace password portion of a database URL with asterisks."""
    # Simple approach: redact between "://" user:PASSWORD@ host
    try:
        if "@" in url and "://" in url:
            prefix, rest = url.split("://", 1)
            if "@" in rest:
                user_pass, host = rest.split("@", 1)
                if ":" in user_pass:
                    user, _ = user_pass.split(":", 1)
                    return f"{prefix}://{user}:****@{host}"
    except ValueError:
        pass
    return url
