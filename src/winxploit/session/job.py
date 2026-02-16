"""
winxploit.session.job - Background job system
==============================================

Provides :class:`Job` (a trackable unit of asynchronous work) and
:class:`JobManager` (a registry that creates, cancels, and monitors
jobs across sessions).

Jobs are the mechanism by which long-running module executions, scans,
and background listeners are tracked without blocking the console.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import traceback
from collections.abc import Awaitable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class JobStatus(Enum):
    """Lifecycle states of a :class:`Job`."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Job data-class
# ---------------------------------------------------------------------------

@dataclass
class Job:
    """A single background task bound to a session.

    Attributes
    ----------
    id:
        Globally unique job identifier (auto-assigned by :class:`JobManager`).
    session_id:
        The session this job belongs to.
    name:
        Human-readable label (e.g. ``"kerberoast-scan"``).
    module_name:
        Optional module that spawned the job.
    status:
        Current lifecycle state.
    created_at:
        When the job was enqueued.
    started_at:
        When execution actually began.
    completed_at:
        When execution finished (success, failure, or cancellation).
    result:
        Arbitrary return value from the coroutine on success.
    error:
        Formatted traceback / error message on failure.
    """

    id: int = 0
    session_id: int = 0
    name: str = ""
    module_name: str | None = None
    status: JobStatus = JobStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    completed_at: datetime | None = None
    result: Any | None = None
    error: str | None = None

    # Internal -- the asyncio Task driving this job.  Not part of the
    # public API; excluded from repr to keep logs clean.
    _task: asyncio.Task[Any] | None = field(default=None, repr=False, compare=False)

    # ------------------------------------------------------------------
    # Convenience properties
    # ------------------------------------------------------------------

    @property
    def is_finished(self) -> bool:
        """Return ``True`` if the job has reached a terminal state."""
        return self.status in {
            JobStatus.COMPLETED,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
        }

    @property
    def elapsed(self) -> float | None:
        """Return wall-clock seconds the job has been running (or ran)."""
        if self.started_at is None:
            return None
        end = self.completed_at or datetime.now(UTC)
        return (end - self.started_at).total_seconds()

    def __str__(self) -> str:
        elapsed = f"{self.elapsed:.1f}s" if self.elapsed is not None else "n/a"
        return (
            f"Job#{self.id} [{self.status.value}] "
            f"{self.name} (session={self.session_id}, elapsed={elapsed})"
        )


# ---------------------------------------------------------------------------
# Job manager
# ---------------------------------------------------------------------------

class JobManager:
    """Registry and executor for background jobs.

    The manager assigns monotonically increasing IDs, wraps user-supplied
    coroutines in :class:`asyncio.Task` instances, and records their
    lifecycle transitions.

    Usage::

        jm = JobManager()
        job = await jm.create_job(session_id=1, name="scan", coro=my_coro())
        await jm.wait_for(job.id)
        print(job.result)
    """

    def __init__(self) -> None:
        self._jobs: dict[int, Job] = {}
        self._next_id: int = 1
        self._lock: asyncio.Lock = asyncio.Lock()

    # ------------------------------------------------------------------
    # Job creation
    # ------------------------------------------------------------------

    async def create_job(
        self,
        session_id: int,
        name: str,
        coro: Awaitable[Any],
        *,
        module_name: str | None = None,
    ) -> Job:
        """Enqueue and immediately start a new background job.

        Parameters
        ----------
        session_id:
            The session the job belongs to.
        name:
            Short descriptive label.
        coro:
            The awaitable that performs the actual work.
        module_name:
            Optional originating module name.

        Returns
        -------
        Job
            The newly created (and already running) job.
        """
        async with self._lock:
            job_id = self._next_id
            self._next_id += 1

        job = Job(
            id=job_id,
            session_id=session_id,
            name=name,
            module_name=module_name,
            status=JobStatus.PENDING,
            created_at=datetime.now(UTC),
        )

        # Wrap the user coroutine so we can track state transitions.
        task = asyncio.create_task(self._run_job(job, coro), name=f"job-{job_id}")
        job._task = task

        async with self._lock:
            self._jobs[job_id] = job

        logger.info("Job #%d (%s) created for session %d.", job_id, name, session_id)
        return job

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------

    async def cancel_job(self, job_id: int) -> bool:
        """Request cancellation of job *job_id*.

        Returns ``True`` if the job was successfully cancelled or was
        already finished.  Returns ``False`` if the job does not exist.
        """
        job = self._jobs.get(job_id)
        if job is None:
            return False

        if job.is_finished:
            return True

        if job._task is not None and not job._task.done():
            job._task.cancel()

        job.status = JobStatus.CANCELLED
        job.completed_at = datetime.now(UTC)
        logger.info("Job #%d cancelled.", job_id)
        return True

    async def cancel_session_jobs(self, session_id: int) -> int:
        """Cancel every active job belonging to *session_id*.

        Returns the number of jobs cancelled.
        """
        count = 0
        for job in list(self._jobs.values()):
            if job.session_id == session_id and not job.is_finished:
                await self.cancel_job(job.id)
                count += 1
        return count

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------

    def get_job(self, job_id: int) -> Job | None:
        """Return the :class:`Job` with *job_id*, or ``None``."""
        return self._jobs.get(job_id)

    def list_jobs(
        self,
        session_id: int | None = None,
        status: JobStatus | None = None,
    ) -> list[Job]:
        """Return jobs matching optional *session_id* and *status* filters."""
        result: list[Job] = []
        for job in self._jobs.values():
            if session_id is not None and job.session_id != session_id:
                continue
            if status is not None and job.status != status:
                continue
            result.append(job)
        return result

    def active_jobs(self, session_id: int | None = None) -> list[Job]:
        """Shorthand: return all PENDING or RUNNING jobs."""
        return [
            j
            for j in self.list_jobs(session_id=session_id)
            if j.status in {JobStatus.PENDING, JobStatus.RUNNING}
        ]

    # ------------------------------------------------------------------
    # Waiting
    # ------------------------------------------------------------------

    async def wait_for(self, job_id: int, *, timeout: float | None = None) -> Job:
        """Block until the job reaches a terminal state.

        Raises :class:`asyncio.TimeoutError` if *timeout* is exceeded.
        Raises :class:`KeyError` if the job does not exist.
        """
        job = self._jobs.get(job_id)
        if job is None:
            raise KeyError(f"No job with id {job_id}")

        if job._task is not None:
            await asyncio.wait_for(asyncio.shield(job._task), timeout=timeout)

        return job

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def prune_finished(self, *, max_age: float = 3600.0) -> int:
        """Remove finished jobs older than *max_age* seconds.

        Returns the number of pruned jobs.
        """
        now = datetime.now(UTC)
        to_prune: list[int] = []

        for job in self._jobs.values():
            if not job.is_finished:
                continue
            if job.completed_at is not None:
                age = (now - job.completed_at).total_seconds()
                if age >= max_age:
                    to_prune.append(job.id)

        for jid in to_prune:
            del self._jobs[jid]

        if to_prune:
            logger.debug("Pruned %d finished jobs.", len(to_prune))

        return len(to_prune)

    async def shutdown(self) -> None:
        """Cancel all running jobs and clear the registry."""
        for job in list(self._jobs.values()):
            if not job.is_finished:
                await self.cancel_job(job.id)
        self._jobs.clear()
        logger.info("JobManager shut down -- all jobs cleared.")

    # ==================================================================
    # Internal
    # ==================================================================

    async def _run_job(self, job: Job, coro: Awaitable[Any]) -> None:
        """Internal wrapper that drives the job lifecycle."""
        job.status = JobStatus.RUNNING
        job.started_at = datetime.now(UTC)

        try:
            job.result = await coro
            job.status = JobStatus.COMPLETED
            logger.info("Job #%d (%s) completed.", job.id, job.name)

        except asyncio.CancelledError:
            job.status = JobStatus.CANCELLED
            logger.info("Job #%d (%s) was cancelled.", job.id, job.name)

        except Exception as exc:
            job.status = JobStatus.FAILED
            job.error = "".join(traceback.format_exception(exc))
            logger.error("Job #%d (%s) failed: %s", job.id, job.name, exc)

        finally:
            job.completed_at = datetime.now(UTC)
