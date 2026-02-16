"""
winxploit.attack_path.fallback_chain - Smart Fallback Chain Builder & Executor
===============================================================================

Provides :class:`FallbackChainBuilder` which converts ranked escalation paths
into an ordered, deduplicated fallback chain respecting OPSEC constraints, and
:class:`ChainExecutor` which asynchronously walks the chain, running each
module's ``check() -> run()`` lifecycle until one succeeds or the chain is
exhausted.

When one technique fails the executor analyses the failure, logs it, and
automatically advances to the next-best alternative.  The chain never crashes
-- all exceptions are caught and recorded as attempt failures.

Usage::

    from winxploit.attack_path.fallback_chain import (
        FallbackChainBuilder,
        ChainExecutor,
    )

    builder = FallbackChainBuilder()
    chain   = builder.build_chain(ranked_paths, opsec_profile="low")
    executor = ChainExecutor()
    result   = await executor.execute_chain(chain, session)

    if result.success:
        print(f"Escalated via {result.successful_module}")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from winxploit.core.module_base import BaseModule, OpsecRating
from winxploit.core.module_result import CheckResult, ModuleResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OPSEC rating ordering (lower index == quieter)
# ---------------------------------------------------------------------------

_OPSEC_ORDER: dict[str, int] = {
    OpsecRating.STEALTH: 0,
    OpsecRating.LOW: 1,
    OpsecRating.MEDIUM: 2,
    OpsecRating.HIGH: 3,
    OpsecRating.LOUD: 4,
    # Fallback for raw string values
    "stealth": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "loud": 4,
}

# Well-known technique categories recognised by the chain builder.
TECHNIQUE_CATEGORIES: tuple[str, ...] = (
    "potato",
    "service",
    "token",
    "uac",
    "kernel",
    "registry",
    "scheduled",
    "com",
)


# ---------------------------------------------------------------------------
# Execution state enum
# ---------------------------------------------------------------------------


class ChainState(StrEnum):
    """Tracks the lifecycle of a chain execution."""

    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ChainEntry:
    """A single entry in the ordered fallback chain.

    Attributes
    ----------
    module_name:
        Fully-qualified module name (e.g. ``"escalate/potato/godpotato"``).
    module_class:
        Reference to the module *class* (not an instance).
    category:
        Technique category (``"potato"``, ``"service"``, ``"token"``, etc.).
    opsec_rating:
        The module's declared OPSEC noise level.
    estimated_reliability:
        A float in ``[0.0, 1.0]`` representing how likely the module is to
        succeed, derived from the path-ranking score and the module's own
        reliability metadata.
    position:
        Zero-based position in the chain.
    """

    module_name: str
    module_class: type[BaseModule]
    category: str
    opsec_rating: str
    estimated_reliability: float
    position: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "module_name": self.module_name,
            "module_class": self.module_class.__qualname__,
            "category": self.category,
            "opsec_rating": self.opsec_rating,
            "estimated_reliability": self.estimated_reliability,
            "position": self.position,
        }

    def __repr__(self) -> str:
        return (
            f"<ChainEntry #{self.position} "
            f"module={self.module_name!r} "
            f"cat={self.category!r} "
            f"opsec={self.opsec_rating!r}>"
        )


@dataclass(slots=True)
class ChainAttempt:
    """Records the outcome of executing a single chain entry.

    Attributes
    ----------
    module_name:
        Name of the module that was attempted.
    check_result:
        The :class:`CheckResult` from the module's ``check()`` call, or
        ``None`` if the check was skipped or failed with an exception.
    run_result:
        The :class:`ModuleResult` from the module's ``run()`` call, or
        ``None`` if the module was not run (e.g. check failed).
    failure_reason:
        Human-readable explanation of why the attempt failed, or an empty
        string on success.
    duration_ms:
        Wall-clock duration of the attempt in milliseconds.
    timestamp:
        UTC time when the attempt started.
    skipped:
        ``True`` if the entry was skipped without execution (e.g. due to
        the failure analyser advising a skip).
    skip_reason:
        Explanation for why the entry was skipped, if ``skipped`` is ``True``.
    """

    module_name: str
    check_result: CheckResult | None = None
    run_result: ModuleResult | None = None
    failure_reason: str = ""
    duration_ms: float = 0.0
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    skipped: bool = False
    skip_reason: str = ""

    @property
    def succeeded(self) -> bool:
        """Return ``True`` if the attempt resulted in a successful module run."""
        return (
            self.run_result is not None
            and self.run_result.success
            and not self.skipped
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "module_name": self.module_name,
            "check_result": self.check_result.to_dict()
            if self.check_result
            else None,
            "run_result": self.run_result.to_dict()
            if self.run_result
            else None,
            "failure_reason": self.failure_reason,
            "duration_ms": self.duration_ms,
            "timestamp": self.timestamp.isoformat(),
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
        }


@dataclass(slots=True)
class ChainResult:
    """Aggregate outcome of executing an entire fallback chain.

    Attributes
    ----------
    entries_total:
        Total number of entries in the chain.
    entries_attempted:
        Number of entries that were actually executed (check + run).
    entries_skipped:
        Number of entries that were skipped.
    success:
        ``True`` if at least one module succeeded.
    successful_module:
        Name of the module that succeeded, or an empty string.
    attempts:
        Ordered list of :class:`ChainAttempt` records for every entry that
        was either attempted or skipped.
    total_duration_ms:
        Wall-clock duration of the entire chain execution in milliseconds.
    chain_state:
        Final state of the chain (completed, cancelled, paused).
    """

    entries_total: int = 0
    entries_attempted: int = 0
    entries_skipped: int = 0
    success: bool = False
    successful_module: str = ""
    attempts: list[ChainAttempt] = field(default_factory=list)
    total_duration_ms: float = 0.0
    chain_state: str = ChainState.COMPLETED

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "entries_total": self.entries_total,
            "entries_attempted": self.entries_attempted,
            "entries_skipped": self.entries_skipped,
            "success": self.success,
            "successful_module": self.successful_module,
            "attempts": [a.to_dict() for a in self.attempts],
            "total_duration_ms": self.total_duration_ms,
            "chain_state": self.chain_state,
        }

    @property
    def failed_attempts(self) -> list[ChainAttempt]:
        """Return only the attempts that resulted in failure."""
        return [
            a for a in self.attempts
            if not a.succeeded and not a.skipped
        ]

    @property
    def skipped_attempts(self) -> list[ChainAttempt]:
        """Return only the attempts that were skipped."""
        return [a for a in self.attempts if a.skipped]


# ---------------------------------------------------------------------------
# FallbackChainBuilder
# ---------------------------------------------------------------------------


class FallbackChainBuilder:
    """Converts ranked escalation paths into an ordered, deduplicated fallback chain.

    The builder flattens a list of ranked paths (each containing one or more
    module references), groups them by technique category, deduplicates so no
    technique is attempted twice, and optionally filters by an OPSEC profile
    constraint.

    Example::

        builder = FallbackChainBuilder()
        chain = builder.build_chain(ranked_paths, opsec_profile="medium")
        serialised = builder.chain_to_dict(chain)
    """

    def build_chain(
        self,
        ranked_paths: Sequence[dict[str, Any]],
        *,
        opsec_profile: str | None = None,
        max_attempts: int = 10,
    ) -> list[ChainEntry]:
        """Create an ordered fallback chain from ranked escalation paths.

        Parameters
        ----------
        ranked_paths:
            An ordered sequence of path dictionaries, each containing at
            minimum ``"module_name"``, ``"module_class"``, and optionally
            ``"score"``, ``"category"``, ``"opsec_rating"``, and
            ``"reliability"``.  The list should already be sorted with the
            most preferred path first.
        opsec_profile:
            Maximum OPSEC noise level to allow.  Any module louder than
            this threshold is excluded from the chain.  Accepted values:
            ``"stealth"``, ``"low"``, ``"medium"``, ``"high"``, ``"loud"``,
            or ``None`` (no filtering).
        max_attempts:
            Maximum number of entries to include in the chain.

        Returns
        -------
        list[ChainEntry]
            The ordered fallback chain ready for execution.
        """
        if max_attempts < 1:
            max_attempts = 1

        logger.info(
            "Building fallback chain from %d ranked paths "
            "(opsec_profile=%s, max_attempts=%d)",
            len(ranked_paths),
            opsec_profile,
            max_attempts,
        )

        # -- Step 1: Flatten and extract candidate modules --
        candidates = self._flatten_paths(ranked_paths)
        logger.debug("Flattened to %d candidate modules", len(candidates))

        # -- Step 2: OPSEC filtering --
        if opsec_profile is not None:
            candidates = self._filter_by_opsec(candidates, opsec_profile)
            logger.debug(
                "%d candidates remain after OPSEC filtering (max=%s)",
                len(candidates),
                opsec_profile,
            )

        # -- Step 3: Deduplicate (preserve order, first occurrence wins) --
        candidates = self._deduplicate(candidates)
        logger.debug("%d candidates after deduplication", len(candidates))

        # -- Step 4: Trim to max_attempts --
        candidates = candidates[:max_attempts]

        # -- Step 5: Assign positions and build ChainEntry objects --
        chain: list[ChainEntry] = []
        for idx, cand in enumerate(candidates):
            entry = ChainEntry(
                module_name=cand["module_name"],
                module_class=cand["module_class"],
                category=cand.get("category", self._infer_category(cand["module_name"])),
                opsec_rating=cand.get("opsec_rating", "medium"),
                estimated_reliability=cand.get("reliability", 0.5),
                position=idx,
            )
            chain.append(entry)

        logger.info(
            "Fallback chain built: %d entries [%s]",
            len(chain),
            " -> ".join(e.module_name for e in chain),
        )
        return chain

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    @staticmethod
    def chain_to_dict(chain: list[ChainEntry]) -> list[dict[str, Any]]:
        """Serialise a chain to a list of JSON-safe dictionaries.

        Parameters
        ----------
        chain:
            The chain to serialise.

        Returns
        -------
        list[dict[str, Any]]
            A list of dictionaries, one per :class:`ChainEntry`.
        """
        return [entry.to_dict() for entry in chain]

    @staticmethod
    def chain_from_dict(
        data: list[dict[str, Any]],
        module_registry: dict[str, type[BaseModule]],
    ) -> list[ChainEntry]:
        """Reconstruct a chain from serialised dictionaries.

        Parameters
        ----------
        data:
            List of dictionaries produced by :meth:`chain_to_dict`.
        module_registry:
            A mapping of module name to module class, used to resolve
            ``module_class`` references.

        Returns
        -------
        list[ChainEntry]
            The reconstructed chain.

        Raises
        ------
        KeyError
            If a module name referenced in *data* is not present in
            *module_registry*.
        """
        chain: list[ChainEntry] = []
        for idx, entry_data in enumerate(data):
            mod_name = entry_data["module_name"]
            if mod_name not in module_registry:
                raise KeyError(
                    f"Module '{mod_name}' not found in module registry; "
                    f"cannot reconstruct chain entry #{idx}"
                )
            chain.append(
                ChainEntry(
                    module_name=mod_name,
                    module_class=module_registry[mod_name],
                    category=entry_data.get("category", "unknown"),
                    opsec_rating=entry_data.get("opsec_rating", "medium"),
                    estimated_reliability=entry_data.get(
                        "estimated_reliability", 0.5
                    ),
                    position=idx,
                )
            )
        return chain

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _flatten_paths(
        ranked_paths: Sequence[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Flatten ranked paths into a flat list of candidate module dicts.

        Each ranked path may contain a single module reference or a list of
        modules under a ``"modules"`` key.  The output preserves the original
        ranking order.
        """
        flat: list[dict[str, Any]] = []
        for path in ranked_paths:
            # If the path contains a nested list of modules, expand them.
            if "modules" in path and isinstance(path["modules"], (list, tuple)):
                for mod in path["modules"]:
                    entry = dict(mod)
                    # Inherit path-level attributes that modules may lack.
                    entry.setdefault("score", path.get("score", 0.0))
                    entry.setdefault("category", path.get("category", ""))
                    flat.append(entry)
            elif "module_name" in path and "module_class" in path:
                flat.append(dict(path))
            else:
                logger.debug(
                    "Skipping ranked path entry with no module_name/module_class: %s",
                    path.get("name", "<unnamed>"),
                )
        return flat

    @staticmethod
    def _filter_by_opsec(
        candidates: list[dict[str, Any]],
        max_profile: str,
    ) -> list[dict[str, Any]]:
        """Remove candidates whose OPSEC rating exceeds *max_profile*.

        Parameters
        ----------
        candidates:
            Flat list of candidate module dicts.
        max_profile:
            Maximum allowed OPSEC noise level.

        Returns
        -------
        list[dict[str, Any]]
            Filtered candidates.
        """
        max_level = _OPSEC_ORDER.get(max_profile.lower(), 4)
        filtered: list[dict[str, Any]] = []
        for cand in candidates:
            rating = cand.get("opsec_rating", "medium")
            cand_level = _OPSEC_ORDER.get(str(rating).lower(), 2)
            if cand_level <= max_level:
                filtered.append(cand)
            else:
                logger.debug(
                    "OPSEC filter: excluding %s (rating=%s > max=%s)",
                    cand.get("module_name", "?"),
                    rating,
                    max_profile,
                )
        return filtered

    @staticmethod
    def _deduplicate(
        candidates: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Remove duplicate module names, keeping the first occurrence.

        Parameters
        ----------
        candidates:
            Flat list of candidate module dicts (order is significant).

        Returns
        -------
        list[dict[str, Any]]
            Deduplicated list.
        """
        seen: set[str] = set()
        unique: list[dict[str, Any]] = []
        for cand in candidates:
            name = cand.get("module_name", "")
            if name and name not in seen:
                seen.add(name)
                unique.append(cand)
        return unique

    @staticmethod
    def _infer_category(module_name: str) -> str:
        """Attempt to infer a technique category from the module name.

        Examines path segments for well-known category keywords such as
        ``"potato"``, ``"service"``, ``"token"``, ``"uac"``, ``"kernel"``,
        ``"registry"``, ``"scheduled"``, and ``"com"``.

        Parameters
        ----------
        module_name:
            Fully-qualified module name (e.g.
            ``"escalate/potato/godpotato"``).

        Returns
        -------
        str
            The inferred category, or ``"unknown"`` if no match is found.
        """
        name_lower = module_name.lower()
        for cat in TECHNIQUE_CATEGORIES:
            if cat in name_lower:
                return cat
        return "unknown"

    # ------------------------------------------------------------------
    # Grouping utility (public, for reporting or UI purposes)
    # ------------------------------------------------------------------

    @staticmethod
    def group_by_category(
        chain: list[ChainEntry],
    ) -> dict[str, list[ChainEntry]]:
        """Group chain entries by technique category.

        Parameters
        ----------
        chain:
            The chain to group.

        Returns
        -------
        dict[str, list[ChainEntry]]
            Mapping of category name to list of entries.
        """
        groups: dict[str, list[ChainEntry]] = {}
        for entry in chain:
            groups.setdefault(entry.category, []).append(entry)
        return groups


# ---------------------------------------------------------------------------
# ChainExecutor
# ---------------------------------------------------------------------------


class ChainExecutor:
    """Asynchronously executes a fallback chain against a target session.

    For each entry in the chain the executor:

    1. Instantiates the module.
    2. Runs ``check()`` -- if the check reports *not vulnerable*, the entry
       is recorded as a check-failure and execution moves to the next entry.
    3. Runs ``run()`` -- if the result is successful and ``stop_on_success``
       is ``True``, execution halts and the result is returned immediately.
    4. On failure the executor optionally consults a
       :class:`~winxploit.attack_path.failure_analyzer.FailureAnalyzer` to
       decide whether subsequent similar modules should be skipped.
    5. Runs ``cleanup()`` if the module supports it and the attempt failed.

    The executor catches **all** exceptions so that the chain never crashes.

    Parameters
    ----------
    failure_analyzer:
        An optional :class:`FailureAnalyzer` instance.  When provided, the
        executor uses it to categorise failures and decide whether to skip
        similar modules later in the chain.
    module_timeout:
        Default per-module timeout in seconds.  Can be overridden per-entry
        via the module's own ``TIMEOUT`` option if set.
    total_timeout:
        Maximum wall-clock seconds for the entire chain execution.  Set to
        ``0`` to disable the total timeout.
    """

    def __init__(
        self,
        *,
        failure_analyzer: Any | None = None,
        module_timeout: float = 120.0,
        total_timeout: float = 0.0,
    ) -> None:
        self._failure_analyzer = failure_analyzer
        self._module_timeout = module_timeout
        self._total_timeout = total_timeout

        # Pause / resume support
        self._pause_event: asyncio.Event = asyncio.Event()
        self._pause_event.set()  # Not paused initially.
        self._cancel_requested: bool = False
        self._state: ChainState = ChainState.PENDING

    # ------------------------------------------------------------------
    # Public execution entry point
    # ------------------------------------------------------------------

    async def execute_chain(
        self,
        chain: list[ChainEntry],
        session: Any,
        *,
        stop_on_success: bool = True,
    ) -> ChainResult:
        """Run every module in *chain* sequentially until success or exhaustion.

        Parameters
        ----------
        chain:
            An ordered list of :class:`ChainEntry` objects as produced by
            :meth:`FallbackChainBuilder.build_chain`.
        session:
            An active session implementing the
            :class:`~winxploit.core.module_base.SessionProtocol`.
        stop_on_success:
            If ``True`` (the default), execution halts as soon as one
            module reports success.  If ``False``, all entries are
            attempted regardless.

        Returns
        -------
        ChainResult
            Comprehensive execution log with success/failure status and
            timing information.
        """
        self._state = ChainState.RUNNING
        self._cancel_requested = False

        result = ChainResult(
            entries_total=len(chain),
            chain_state=ChainState.RUNNING,
        )

        if not chain:
            logger.warning("execute_chain called with an empty chain")
            result.chain_state = ChainState.COMPLETED
            return result

        logger.info(
            "Starting chain execution: %d entries, stop_on_success=%s",
            len(chain),
            stop_on_success,
        )

        chain_start = time.monotonic()
        modules_to_skip: set[str] = set()

        for entry in chain:
            # ---- Check for cancellation ----
            if self._cancel_requested:
                logger.info("Chain execution cancelled at entry #%d", entry.position)
                self._state = ChainState.CANCELLED
                result.chain_state = ChainState.CANCELLED
                break

            # ---- Check for pause ----
            if not self._pause_event.is_set():
                logger.info("Chain execution paused at entry #%d", entry.position)
                self._state = ChainState.PAUSED
                result.chain_state = ChainState.PAUSED
                await self._pause_event.wait()
                if self._cancel_requested:
                    result.chain_state = ChainState.CANCELLED
                    break
                self._state = ChainState.RUNNING
                result.chain_state = ChainState.RUNNING
                logger.info("Chain execution resumed")

            # ---- Check total timeout ----
            if self._total_timeout > 0:
                elapsed = time.monotonic() - chain_start
                if elapsed >= self._total_timeout:
                    logger.warning(
                        "Total chain timeout reached (%.1fs >= %.1fs) at entry #%d",
                        elapsed,
                        self._total_timeout,
                        entry.position,
                    )
                    break

            # ---- Check if this module should be skipped ----
            if entry.module_name in modules_to_skip:
                attempt = ChainAttempt(
                    module_name=entry.module_name,
                    skipped=True,
                    skip_reason=(
                        "Skipped by failure analyser based on prior failure"
                    ),
                    timestamp=datetime.now(UTC),
                )
                result.attempts.append(attempt)
                result.entries_skipped += 1
                logger.info(
                    "Skipping %s (advised by failure analyser)",
                    entry.module_name,
                )
                continue

            # ---- Execute this entry ----
            attempt = await self._execute_entry(entry, session)
            result.attempts.append(attempt)

            if attempt.skipped:
                result.entries_skipped += 1
            else:
                result.entries_attempted += 1

            # ---- Success handling ----
            if attempt.succeeded:
                result.success = True
                result.successful_module = entry.module_name
                logger.info(
                    "Chain SUCCESS via %s (entry #%d, %.0fms)",
                    entry.module_name,
                    entry.position,
                    attempt.duration_ms,
                )
                if stop_on_success:
                    break
            else:
                # ---- Failure analysis ----
                if (
                    self._failure_analyzer is not None
                    and not attempt.skipped
                ):
                    self._apply_failure_analysis(
                        attempt, entry, chain, modules_to_skip
                    )

        chain_end = time.monotonic()
        result.total_duration_ms = (chain_end - chain_start) * 1000.0

        if self._state != ChainState.CANCELLED:
            self._state = ChainState.COMPLETED
            result.chain_state = ChainState.COMPLETED

        logger.info(
            "Chain execution complete: success=%s, attempted=%d/%d, "
            "skipped=%d, total_time=%.0fms",
            result.success,
            result.entries_attempted,
            result.entries_total,
            result.entries_skipped,
            result.total_duration_ms,
        )

        return result

    # ------------------------------------------------------------------
    # Pause / resume / cancel
    # ------------------------------------------------------------------

    def pause(self) -> None:
        """Request the chain to pause before the next entry.

        The pause takes effect before the next module is executed.  Call
        :meth:`resume` to continue.
        """
        logger.info("Chain pause requested")
        self._pause_event.clear()

    def resume(self) -> None:
        """Resume a paused chain execution."""
        logger.info("Chain resume requested")
        self._pause_event.set()

    def cancel(self) -> None:
        """Request the chain to cancel after the current entry finishes.

        If the chain is paused it will be unpaused so the cancellation
        can take effect.
        """
        logger.info("Chain cancel requested")
        self._cancel_requested = True
        self._pause_event.set()  # Unpause so the loop can see the cancel.

    @property
    def state(self) -> ChainState:
        """Return the current execution state."""
        return self._state

    # ------------------------------------------------------------------
    # Internal: execute a single chain entry
    # ------------------------------------------------------------------

    async def _execute_entry(
        self,
        entry: ChainEntry,
        session: Any,
    ) -> ChainAttempt:
        """Execute one chain entry through the full check -> run -> cleanup cycle.

        Parameters
        ----------
        entry:
            The :class:`ChainEntry` to execute.
        session:
            An active target session.

        Returns
        -------
        ChainAttempt
            A record of the attempt outcome.
        """
        attempt = ChainAttempt(
            module_name=entry.module_name,
            timestamp=datetime.now(UTC),
        )
        entry_start = time.monotonic()

        logger.info(
            "Executing chain entry #%d: %s (category=%s, opsec=%s)",
            entry.position,
            entry.module_name,
            entry.category,
            entry.opsec_rating,
        )

        # -- Instantiate module --
        try:
            module = entry.module_class()
        except Exception as exc:
            attempt.failure_reason = f"Failed to instantiate module: {exc}"
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.error(
                "Could not instantiate %s: %s", entry.module_name, exc
            )
            return attempt

        # -- Preflight check --
        check_result: CheckResult | None = None
        try:
            check_result = await asyncio.wait_for(
                module.check(session),
                timeout=self._module_timeout,
            )
            attempt.check_result = check_result
        except TimeoutError:
            attempt.failure_reason = (
                f"Module check() timed out after {self._module_timeout}s"
            )
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.warning(
                "%s check() timed out after %.0fs",
                entry.module_name,
                self._module_timeout,
            )
            return attempt
        except Exception as exc:
            attempt.failure_reason = f"Module check() raised exception: {exc}"
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.warning(
                "%s check() exception: %s", entry.module_name, exc
            )
            return attempt

        # -- Evaluate check result --
        if check_result is not None and not check_result.vulnerable:
            attempt.failure_reason = (
                f"Check reported not vulnerable: {check_result.details}"
            )
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.info(
                "%s check negative: %s",
                entry.module_name,
                check_result.details,
            )
            return attempt

        # -- Run the module --
        run_result: ModuleResult | None = None
        try:
            run_result = await asyncio.wait_for(
                module.run(session),
                timeout=self._module_timeout,
            )
            attempt.run_result = run_result
        except TimeoutError:
            attempt.failure_reason = (
                f"Module run() timed out after {self._module_timeout}s"
            )
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.warning(
                "%s run() timed out after %.0fs",
                entry.module_name,
                self._module_timeout,
            )
            # Attempt cleanup on timeout
            await self._safe_cleanup(module, session)
            return attempt
        except Exception as exc:
            attempt.failure_reason = f"Module run() raised exception: {exc}"
            attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0
            logger.warning(
                "%s run() exception: %s", entry.module_name, exc
            )
            await self._safe_cleanup(module, session)
            return attempt

        # -- Evaluate run result --
        if run_result is not None and not run_result.success:
            attempt.failure_reason = (
                run_result.error
                or "Module run() returned failure with no error message"
            )
            logger.info(
                "%s run() failed: %s",
                entry.module_name,
                attempt.failure_reason,
            )
            # Cleanup on failure
            await self._safe_cleanup(module, session)

        attempt.duration_ms = (time.monotonic() - entry_start) * 1000.0

        if attempt.succeeded:
            logger.info(
                "%s succeeded in %.0fms",
                entry.module_name,
                attempt.duration_ms,
            )

        return attempt

    # ------------------------------------------------------------------
    # Internal: cleanup helper
    # ------------------------------------------------------------------

    async def _safe_cleanup(
        self,
        module: BaseModule,
        session: Any,
    ) -> None:
        """Run ``module.cleanup(session)`` and swallow all exceptions.

        Only runs if the module declares ``cleanup_supported = True``.
        """
        if not getattr(module, "cleanup_supported", False):
            return
        try:
            await asyncio.wait_for(
                module.cleanup(session),
                timeout=30.0,
            )
            logger.debug("Cleanup completed for %s", module.name)
        except TimeoutError:
            logger.warning("Cleanup timed out for %s", module.name)
        except Exception as exc:
            logger.warning("Cleanup failed for %s: %s", module.name, exc)

    # ------------------------------------------------------------------
    # Internal: failure analysis integration
    # ------------------------------------------------------------------

    def _apply_failure_analysis(
        self,
        attempt: ChainAttempt,
        entry: ChainEntry,
        chain: list[ChainEntry],
        modules_to_skip: set[str],
    ) -> None:
        """Consult the failure analyser and mark modules to skip.

        Parameters
        ----------
        attempt:
            The failed attempt to analyse.
        entry:
            The chain entry that failed.
        chain:
            The full chain (to find remaining entries).
        modules_to_skip:
            Mutable set of module names that should be skipped in
            subsequent iterations.
        """
        if self._failure_analyzer is None:
            return

        try:
            failure_cat = self._failure_analyzer.analyze(
                module_name=attempt.module_name,
                check_result=attempt.check_result,
                run_result=attempt.run_result,
            )

            # Get remaining entries (after current position).
            remaining = [e for e in chain if e.position > entry.position]

            skip_advice = self._failure_analyzer.should_skip_similar(
                failure_category=failure_cat,
                remaining_modules=remaining,
            )

            for skip_name in skip_advice:
                if skip_name not in modules_to_skip:
                    modules_to_skip.add(skip_name)
                    logger.info(
                        "Failure analyser advises skipping %s "
                        "(based on %s failure of %s)",
                        skip_name,
                        failure_cat.value if hasattr(failure_cat, "value") else failure_cat,
                        entry.module_name,
                    )

        except Exception as exc:
            logger.debug(
                "Failure analysis failed for %s: %s",
                attempt.module_name,
                exc,
            )
