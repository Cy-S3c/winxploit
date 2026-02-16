"""
winxploit.session - Session management
=======================================

The session package provides the runtime representation of active
connections to target hosts.  A :class:`Session` wraps a transport,
caches identity metadata, and exposes high-level operations.  The
:class:`SessionManager` is the single point of control for creating,
querying, and tearing down sessions.

Quick start::

    from winxploit.session import SessionManager
    from winxploit.transport import Credential, TransportProtocol

    mgr = SessionManager()
    session = await mgr.create_session(
        host="10.0.0.5",
        protocol=TransportProtocol.SMB,
        credential=Credential(username="admin", password="P@ss"),
    )
    result = await session.execute("whoami")
    await mgr.shutdown()

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.session.job import (
    Job,
    JobManager,
    JobStatus,
)
from winxploit.session.manager import SessionManager
from winxploit.session.session import (
    IntegrityLevel,
    Session,
    SessionStatus,
)

__all__: list[str] = [
    # Session
    "Session",
    "SessionStatus",
    "IntegrityLevel",
    # Jobs
    "Job",
    "JobManager",
    "JobStatus",
    # Manager
    "SessionManager",
]
