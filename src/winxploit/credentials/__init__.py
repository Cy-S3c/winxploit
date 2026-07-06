"""
winxploit.credentials - Credential Management Subsystem
========================================================

Provides centralized credential storage, auto-detection, format conversion,
deduplication, and provenance tracking for the Winxploit framework.

Key components:

- :class:`Credential`: Immutable credential data object with rich metadata.
- :class:`CredentialType`: Enumeration of supported credential types.
- :class:`CredentialStore`: Async credential CRUD, search, and provenance.
- :class:`CredentialDetector`: Auto-detection of credential formats.
- :class:`CredentialConverter`: Format conversion between offensive tools.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.credentials.converter import CredentialConverter
from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.detector import CredentialDetector
from winxploit.credentials.store import CredentialStore

__all__: list[str] = [
    "Credential",
    "CredentialType",
    "CredentialStore",
    "CredentialDetector",
    "CredentialConverter",
]
