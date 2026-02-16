"""
winxploit.utils.logging - Framework Logging Configuration
==========================================================

Sets up structured logging with two output channels:

1. **Console** -- Colourised output via :class:`rich.logging.RichHandler`
   at INFO level (configurable).
2. **File** -- :class:`logging.handlers.RotatingFileHandler` writing to
   ``~/.winxploit/logs/winxploit.log`` at INFO level, with a companion
   debug log at ``~/.winxploit/logs/debug.log`` that captures DEBUG.

Usage
-----
Call :func:`setup_logging` once at framework startup, then obtain
module-specific loggers with :func:`get_logger`::

    from winxploit.utils.logging import setup_logging, get_logger

    setup_logging()  # once
    logger = get_logger(__name__)
    logger.info("Module loaded")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Final

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_LOG_DIR: Final[Path] = Path.home() / ".winxploit" / "logs"

_MAIN_LOG: Final[str] = "winxploit.log"
_DEBUG_LOG: Final[str] = "debug.log"

_MAX_BYTES: Final[int] = 10 * 1024 * 1024  # 10 MiB per log file
_BACKUP_COUNT: Final[int] = 5

_FILE_FORMAT: Final[str] = (
    "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
)
_DATE_FORMAT: Final[str] = "%Y-%m-%d %H:%M:%S"

_ROOT_LOGGER_NAME: Final[str] = "winxploit"

_setup_done: bool = False


def setup_logging(
    *,
    console_level: int = logging.INFO,
    file_level: int = logging.INFO,
    debug_file_level: int = logging.DEBUG,
    log_dir: Path | str | None = None,
    quiet: bool = False,
) -> logging.Logger:
    """Initialise the Winxploit logging subsystem.

    Safe to call multiple times -- subsequent calls are no-ops.

    Parameters
    ----------
    console_level:
        Minimum level for console output.
    file_level:
        Minimum level for the main log file.
    debug_file_level:
        Minimum level for the debug log file.
    log_dir:
        Override the default log directory (``~/.winxploit/logs``).
    quiet:
        If ``True``, suppress console output entirely.

    Returns
    -------
    logging.Logger
        The root ``winxploit`` logger.
    """
    global _setup_done
    if _setup_done:
        return logging.getLogger(_ROOT_LOGGER_NAME)
    _setup_done = True

    root_logger = logging.getLogger(_ROOT_LOGGER_NAME)
    root_logger.setLevel(logging.DEBUG)
    root_logger.propagate = False

    # Prevent duplicate handlers if the user somehow calls setup twice
    # (belt-and-suspenders alongside the _setup_done flag).
    if root_logger.handlers:
        return root_logger

    # ------------------------------------------------------------------
    # Console handler (Rich)
    # ------------------------------------------------------------------
    if not quiet:
        console_handler = _make_rich_handler(console_level)
        root_logger.addHandler(console_handler)

    # ------------------------------------------------------------------
    # File handlers
    # ------------------------------------------------------------------
    effective_log_dir = Path(log_dir) if log_dir else _LOG_DIR
    effective_log_dir.mkdir(parents=True, exist_ok=True)

    # Main log (INFO+)
    main_handler = _make_rotating_handler(
        effective_log_dir / _MAIN_LOG,
        file_level,
    )
    root_logger.addHandler(main_handler)

    # Debug log (DEBUG+)
    debug_handler = _make_rotating_handler(
        effective_log_dir / _DEBUG_LOG,
        debug_file_level,
    )
    root_logger.addHandler(debug_handler)

    root_logger.debug(
        "Logging initialised: console=%s file=%s debug=%s dir=%s",
        logging.getLevelName(console_level),
        logging.getLevelName(file_level),
        logging.getLevelName(debug_file_level),
        effective_log_dir,
    )

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the ``winxploit`` namespace.

    If *name* does not already start with ``winxploit.``, it is
    automatically prefixed so that it inherits the framework's
    handler configuration.

    Parameters
    ----------
    name:
        Logger name -- typically ``__name__`` of the calling module.

    Returns
    -------
    logging.Logger
        A configured logger instance.
    """
    if not name.startswith(_ROOT_LOGGER_NAME):
        name = f"{_ROOT_LOGGER_NAME}.{name}"
    return logging.getLogger(name)


def reset_logging() -> None:
    """Tear down the logging configuration.

    Primarily useful in tests to allow :func:`setup_logging` to be
    re-invoked with different parameters.
    """
    global _setup_done

    root_logger = logging.getLogger(_ROOT_LOGGER_NAME)
    for handler in list(root_logger.handlers):
        handler.close()
        root_logger.removeHandler(handler)

    _setup_done = False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _make_rich_handler(level: int) -> logging.Handler:
    """Create a RichHandler for console output.

    Falls back to a plain :class:`logging.StreamHandler` if ``rich`` is
    not installed.
    """
    try:
        from rich.logging import RichHandler

        handler = RichHandler(
            level=level,
            show_time=True,
            show_path=False,
            markup=True,
            rich_tracebacks=True,
            tracebacks_show_locals=False,
            log_time_format="[%X]",
        )
    except ImportError:
        handler = logging.StreamHandler(sys.stderr)  # type: ignore[assignment]
        handler.setLevel(level)
        formatter = logging.Formatter(
            fmt="%(asctime)s %(levelname)-8s %(name)s  %(message)s",
            datefmt=_DATE_FORMAT,
        )
        handler.setFormatter(formatter)

    return handler


def _make_rotating_handler(path: Path, level: int) -> RotatingFileHandler:
    """Create a :class:`RotatingFileHandler` for the given path and level."""
    handler = RotatingFileHandler(
        filename=str(path),
        maxBytes=_MAX_BYTES,
        backupCount=_BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setLevel(level)
    formatter = logging.Formatter(fmt=_FILE_FORMAT, datefmt=_DATE_FORMAT)
    handler.setFormatter(formatter)
    return handler
