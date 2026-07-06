"""
winxploit.credentials.store - Credential Store
===============================================

Provides :class:`CredentialStore`, the centralised, async-safe credential
management service for the Winxploit framework.

The store is backed by an in-memory dictionary keyed on auto-incremented
integer IDs.  A persistent backend (SQLAlchemy / SQLite / PostgreSQL) can
be wired in by subclassing and overriding the ``_persist_*`` hooks; the
in-memory implementation is fully functional for solo engagements and
testing.

Thread / task safety is achieved through :class:`asyncio.Lock`.

Key capabilities:

* **Auto-dedup** on :meth:`add` -- if an identical credential already
  exists (same type + domain + username + value), the existing record is
  returned instead of creating a duplicate.
* **Provenance chain** via ``parent_credential_id`` -- :meth:`get_provenance_chain`
  walks the chain from a given credential up to the root.
* **Best-credential selection** -- :meth:`get_best_for_host` returns the
  most useful credential for a given host + optional protocol, preferring
  verified admin credentials.
* **Import / export** in ``domain/user:secret`` line format.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.credentials.credential import Credential, CredentialType

logger = logging.getLogger(__name__)


class CredentialStore:
    """Centralised credential management with auto-ingest, dedup, and
    provenance tracking.

    Parameters
    ----------
    credentials:
        Optional initial list of credentials to seed the store.
    """

    def __init__(
        self,
        credentials: list[Credential] | None = None,
        *,
        event_bus: object | None = None,
    ) -> None:
        self._store: dict[int, Credential] = {}
        self._next_id: int = 1
        self._lock: asyncio.Lock = asyncio.Lock()
        self._event_bus = event_bus

        if credentials:
            for cred in credentials:
                self._insert_unlocked(cred)

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    async def add(self, credential: Credential) -> Credential:
        """Add a credential to the store, returning the persisted instance.

        If a semantically identical credential already exists (checked via
        :meth:`Credential.matches`), the *existing* record is returned and
        any new provenance / tag / note information is merged.

        Parameters
        ----------
        credential:
            Credential to add.

        Returns
        -------
        Credential
            The stored credential (with ``id`` assigned).
        """
        async with self._lock:
            # Dedup check
            for existing in self._store.values():
                if existing.matches(credential):
                    self._merge_metadata(existing, credential)
                    logger.debug(
                        "Credential dedup: merged into existing id=%d (%s\\%s)",
                        existing.id,
                        existing.domain,
                        existing.username,
                    )
                    return existing

            stored = self._insert_unlocked(credential)
            logger.info(
                "Credential added: id=%d type=%s %s\\%s",
                stored.id,
                stored.type.value,
                stored.domain,
                stored.username,
            )

        # Publish outside the lock — only on the new-insert branch.
        if self._event_bus is not None:
            await self._event_bus.publish(
                "credential.found",
                data=self._cred_to_dict(stored),
                source="credential_store",
            )

        return stored

    async def get(self, cred_id: int) -> Credential | None:
        """Retrieve a credential by its ID.

        Parameters
        ----------
        cred_id:
            Integer primary key.

        Returns
        -------
        Credential | None
            The credential, or ``None`` if not found.
        """
        async with self._lock:
            return self._store.get(cred_id)

    async def search(
        self,
        *,
        domain: str | None = None,
        username: str | None = None,
        cred_type: CredentialType | None = None,
        host: str | None = None,
        verified: bool | None = None,
        admin_on: str | None = None,
        tag: str | None = None,
        source_module: str | None = None,
    ) -> list[Credential]:
        """Search for credentials matching zero or more filter criteria.

        All supplied filters are combined with logical AND.

        Parameters
        ----------
        domain:
            Case-insensitive domain match.
        username:
            Case-insensitive username match (substring).
        cred_type:
            Exact :class:`CredentialType` match.
        host:
            Match ``source_host``.
        verified:
            Filter on verification state.
        admin_on:
            Return credentials that have admin on this host.
        tag:
            Return credentials containing this tag.
        source_module:
            Match ``source_module`` (substring).

        Returns
        -------
        list[Credential]
            Matching credentials, ordered by ``obtained_at`` descending.
        """
        async with self._lock:
            results: list[Credential] = []
            for cred in self._store.values():
                if domain is not None and cred.domain.upper() != domain.upper():
                    continue
                if username is not None and username.upper() not in cred.username.upper():
                    continue
                if cred_type is not None and cred.type is not cred_type:
                    continue
                if host is not None and cred.source_host != host:
                    continue
                if verified is not None and cred.verified is not verified:
                    continue
                if admin_on is not None and admin_on not in cred.admin_on:
                    continue
                if tag is not None and tag not in cred.tags:
                    continue
                if source_module is not None and (
                    cred.source_module is None
                    or source_module.lower() not in cred.source_module.lower()
                ):
                    continue
                results.append(cred)

            results.sort(key=lambda c: c.obtained_at, reverse=True)
            return results

    async def update(self, cred_id: int, **kwargs: Any) -> Credential:
        """Update fields on an existing credential.

        Parameters
        ----------
        cred_id:
            ID of the credential to update.
        **kwargs:
            Field names and new values.

        Returns
        -------
        Credential
            The updated credential.

        Raises
        ------
        KeyError
            If ``cred_id`` is not found.
        """
        async with self._lock:
            cred = self._store.get(cred_id)
            if cred is None:
                raise KeyError(f"Credential id={cred_id} not found")
            for key, value in kwargs.items():
                if not hasattr(cred, key):
                    raise AttributeError(
                        f"Credential has no field {key!r}"
                    )
                object.__setattr__(cred, key, value)
            logger.debug("Credential updated: id=%d fields=%s", cred_id, list(kwargs))
            return cred

    async def delete(self, cred_id: int) -> bool:
        """Remove a credential from the store.

        Parameters
        ----------
        cred_id:
            ID of the credential to delete.

        Returns
        -------
        bool
            ``True`` if the credential was found and removed, ``False`` otherwise.
        """
        async with self._lock:
            if cred_id in self._store:
                del self._store[cred_id]
                logger.info("Credential deleted: id=%d", cred_id)
                return True
            return False

    # ------------------------------------------------------------------
    # Advanced queries
    # ------------------------------------------------------------------

    async def get_best_for_host(
        self,
        host: str,
        protocol: str | None = None,
    ) -> Credential | None:
        """Return the most useful credential for accessing *host*.

        Selection priority (highest to lowest):

        1. Verified admin on the target host, matching protocol.
        2. Verified admin on the target host, any protocol.
        3. Verified (non-admin) credential matching protocol.
        4. Verified credential, any protocol.
        5. Unverified plaintext credential.
        6. Unverified hash credential.
        7. Any remaining credential.

        Parameters
        ----------
        host:
            Target IP or hostname.
        protocol:
            Optional protocol to prefer (``"SMB"``, ``"WinRM"``, ...).

        Returns
        -------
        Credential | None
            The best candidate, or ``None`` if no credentials exist.
        """
        async with self._lock:
            candidates = list(self._store.values())

        if not candidates:
            return None

        def _score(cred: Credential) -> tuple[int, int, int, int]:
            """Higher is better."""
            is_admin_on_host = 1 if host in cred.admin_on else 0
            is_verified = 1 if cred.verified else 0
            protocol_match = (
                1
                if protocol and protocol.upper() in (p.upper() for p in cred.verified_protocols)
                else 0
            )
            # Prefer plaintext > hash > other (more versatile)
            type_score = {
                CredentialType.PLAINTEXT: 3,
                CredentialType.NTLM_HASH: 2,
                CredentialType.AES256_KEY: 2,
                CredentialType.AES128_KEY: 1,
                CredentialType.KERBEROS_TGT: 1,
            }.get(cred.type, 0)

            return (is_admin_on_host, is_verified, protocol_match, type_score)

        candidates.sort(key=_score, reverse=True)
        return candidates[0]

    async def mark_verified(
        self,
        cred_id: int,
        protocol: str,
        admin: bool = False,
        host: str | None = None,
    ) -> None:
        """Mark a credential as verified (optionally with admin access).

        Parameters
        ----------
        cred_id:
            ID of the credential.
        protocol:
            Protocol that succeeded (``"SMB"``, ``"WinRM"``, ...).
        admin:
            Whether admin-level access was confirmed.
        host:
            Host against which the credential was verified.

        Raises
        ------
        KeyError
            If ``cred_id`` is not found.
        """
        async with self._lock:
            cred = self._store.get(cred_id)
            if cred is None:
                raise KeyError(f"Credential id={cred_id} not found")

            cred.verified = True
            proto_upper = protocol.upper()
            if proto_upper not in cred.verified_protocols:
                cred.verified_protocols.append(proto_upper)
            if admin and host and host not in cred.admin_on:
                cred.admin_on.append(host)

            logger.info(
                "Credential verified: id=%d protocol=%s admin=%s host=%s",
                cred_id,
                protocol,
                admin,
                host,
            )

        if self._event_bus is not None:
            await self._event_bus.publish(
                "credential.verified",
                data={
                    "id": cred_id,
                    "protocol": protocol,
                    "admin": admin,
                    "host": host,
                },
            )

    async def get_provenance_chain(self, cred_id: int) -> list[Credential]:
        """Walk the provenance chain from a credential back to its root.

        Parameters
        ----------
        cred_id:
            Starting credential ID.

        Returns
        -------
        list[Credential]
            Ordered list from the root credential down to the specified one
            (inclusive).  Empty if *cred_id* does not exist.
        """
        async with self._lock:
            chain: list[Credential] = []
            visited: set[int] = set()
            current_id: int | None = cred_id

            while current_id is not None and current_id not in visited:
                cred = self._store.get(current_id)
                if cred is None:
                    break
                visited.add(current_id)
                chain.append(cred)
                current_id = cred.parent_credential_id

            chain.reverse()
            return chain

    async def get_stats(self) -> dict[str, Any]:
        """Aggregate statistics about the credential store.

        Returns
        -------
        dict
            Keys: ``total``, ``by_type``, ``verified``, ``unverified``,
            ``admin_count``, ``unique_domains``, ``unique_users``.
        """
        async with self._lock:
            creds = list(self._store.values())

        by_type: dict[str, int] = {}
        verified_count = 0
        unverified_count = 0
        admin_count = 0
        domains: set[str] = set()
        users: set[str] = set()

        for cred in creds:
            key = cred.type.value
            by_type[key] = by_type.get(key, 0) + 1
            if cred.verified:
                verified_count += 1
            else:
                unverified_count += 1
            if cred.admin_on:
                admin_count += 1
            if cred.domain:
                domains.add(cred.domain.upper())
            if cred.username:
                users.add(f"{cred.domain.upper()}\\{cred.username.upper()}")

        return {
            "total": len(creds),
            "by_type": by_type,
            "verified": verified_count,
            "unverified": unverified_count,
            "admin_count": admin_count,
            "unique_domains": sorted(domains),
            "unique_users": len(users),
        }

    # ------------------------------------------------------------------
    # Import / Export
    # ------------------------------------------------------------------

    async def import_from_file(
        self,
        path: str,
        source_module: str = "manual",
    ) -> list[Credential]:
        """Import credentials from a text file.

        Supported line formats:

        * ``domain/user:password``
        * ``domain/user -hashes LM:NT``
        * ``domain\\user:password``
        * ``user:password``
        * JSON lines (one credential JSON object per line)

        Blank lines and ``#``-prefixed comments are skipped.

        Parameters
        ----------
        path:
            Filesystem path to the import file.
        source_module:
            Value to set on ``source_module`` for every imported credential.

        Returns
        -------
        list[Credential]
            All credentials that were added (deduplicated).
        """
        from winxploit.credentials.detector import CredentialDetector

        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Import file not found: {path}")

        imported: list[Credential] = []
        text = file_path.read_text(encoding="utf-8", errors="replace")

        for line_num, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            # Try JSON line first
            if line.startswith("{"):
                cred = self._parse_json_line(line, source_module, line_num, path)
                if cred is not None:
                    stored = await self.add(cred)
                    imported.append(stored)
                continue

            # Fall back to credential string parsing
            try:
                cred = CredentialDetector.parse_credential_string(line)
                cred.source_module = source_module
                stored = await self.add(cred)
                imported.append(stored)
            except ValueError:
                logger.warning(
                    "Skipping unparseable line %d in %s: %s",
                    line_num,
                    path,
                    line[:80],
                )

        logger.info("Imported %d credentials from %s", len(imported), path)
        return imported

    async def export_to_file(
        self,
        path: str,
        cred_type: CredentialType | None = None,
    ) -> int:
        """Export credentials to a JSON-lines file.

        Parameters
        ----------
        path:
            Output file path.
        cred_type:
            If supplied, only export credentials of this type.

        Returns
        -------
        int
            Number of credentials written.
        """
        async with self._lock:
            creds = [
                c
                for c in self._store.values()
                if cred_type is None or c.type is cred_type
            ]

        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)

        count = 0
        with file_path.open("w", encoding="utf-8") as fh:
            for cred in creds:
                obj = self._cred_to_dict(cred)
                fh.write(json.dumps(obj, default=str) + "\n")
                count += 1

        logger.info("Exported %d credentials to %s", count, path)
        return count

    async def list_all(self) -> list[Credential]:
        """Return every credential in the store, ordered by ID.

        Returns
        -------
        list[Credential]
            All stored credentials.
        """
        async with self._lock:
            return sorted(self._store.values(), key=lambda c: c.id or 0)

    async def load_from_db(self, db: object) -> int:
        """Warm-load all persisted credentials from the workspace DB into memory.

        Called at startup so a restarted framework immediately resumes with
        the full credential harvest from previous sessions.

        Rows are inserted **directly** into ``_store`` (not via :meth:`add`)
        so that:

        * No ``credential.found`` event is published (avoids re-firing the
          :class:`~winxploit.core.state_recorder.EngagementRecorder` and
          creating duplicate DB rows).
        * The original DB primary key is preserved as the in-memory ``id``.

        The method is **idempotent**: credentials whose ``id`` is already
        present in the store are silently skipped.

        Parameters
        ----------
        db:
            An initialised
            :class:`~winxploit.database.engine.DatabaseEngine`.

        Returns
        -------
        int
            Number of credentials loaded from the database.  Credentials with
            an unrecognised ``cred_type`` are skipped (not counted).
        """
        from winxploit.database.repository import CredentialRepository, HostRepository

        loaded = 0
        try:
            # Phase 1: read all rows and build in-memory Credential objects.
            # All DB I/O happens inside a single session context.
            pending: list[tuple[int, Credential]] = []

            async with db.session() as s:  # type: ignore[union-attr]
                rows = await CredentialRepository(s).get_all()
                host_ip_cache: dict[int, str | None] = {}

                for row in rows:
                    # Resolve source_host_id -> IP via local cache to avoid
                    # issuing a SELECT for every credential that shares a host.
                    source_host_ip: str | None = None
                    if row.source_host_id is not None:
                        if row.source_host_id not in host_ip_cache:
                            host_obj = await HostRepository(s).get_by_id(row.source_host_id)
                            host_ip_cache[row.source_host_id] = (
                                host_obj.ip if host_obj is not None else None
                            )
                        source_host_ip = host_ip_cache[row.source_host_id]

                    # Unknown cred_type → warn and skip; do not crash startup.
                    try:
                        cred_type = CredentialType(row.cred_type)
                    except ValueError:
                        logger.warning(
                            "load_from_db: unknown cred_type %r for row id=%d — skipped",
                            row.cred_type,
                            row.id,
                        )
                        continue

                    cred = Credential(
                        type=cred_type,
                        domain=row.domain or "",
                        username=row.username,
                        value=row.value,
                        source_module=row.source_module,
                        source_session_id=row.source_session_id,
                        source_host=source_host_ip,
                        obtained_at=row.obtained_at,
                        verified=bool(row.verified),
                        verified_protocols=list(row.verified_protocols or []),
                        admin_on=list(row.admin_on_hosts or []),
                        notes=row.notes or "",
                        tags=(list(row.tags) if isinstance(row.tags, list) else []),
                        parent_credential_id=row.parent_credential_id,
                    )
                    pending.append((row.id, cred))

            # Phase 2: bulk-insert under the lock.
            # No I/O inside the lock; the lock guards only in-memory state.
            async with self._lock:
                for db_id, cred in pending:
                    if db_id in self._store:
                        continue  # idempotent — already present
                    cred.id = db_id
                    self._store[db_id] = cred
                    loaded += 1

                # Advance the counter so future add() calls assign fresh IDs.
                if self._store:
                    self._next_id = max(self._next_id, max(self._store) + 1)

        except Exception:
            logger.exception("load_from_db: error loading credentials from workspace DB")

        logger.info("load_from_db: loaded %d credential(s) from database", loaded)
        return loaded

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _insert_unlocked(self, credential: Credential) -> Credential:
        """Assign an ID and insert -- caller must hold ``_lock``."""
        credential.id = self._next_id
        self._store[self._next_id] = credential
        self._next_id += 1
        return credential

    @staticmethod
    def _merge_metadata(existing: Credential, incoming: Credential) -> None:
        """Merge non-destructive metadata from *incoming* into *existing*."""
        if incoming.source_module and not existing.source_module:
            existing.source_module = incoming.source_module
        if incoming.source_session_id is not None and existing.source_session_id is None:
            existing.source_session_id = incoming.source_session_id
        if incoming.source_host and not existing.source_host:
            existing.source_host = incoming.source_host
        if incoming.notes and incoming.notes not in existing.notes:
            existing.notes = (
                f"{existing.notes}\n{incoming.notes}".strip() if existing.notes else incoming.notes
            )
        for tag in incoming.tags:
            if tag not in existing.tags:
                existing.tags.append(tag)
        for proto in incoming.verified_protocols:
            if proto not in existing.verified_protocols:
                existing.verified_protocols.append(proto)
        for host in incoming.admin_on:
            if host not in existing.admin_on:
                existing.admin_on.append(host)
        if incoming.verified:
            existing.verified = True

    @staticmethod
    def _cred_to_dict(cred: Credential) -> dict[str, Any]:
        """Serialise a credential to a JSON-safe dict."""
        return {
            "id": cred.id,
            "type": cred.type.value,
            "domain": cred.domain,
            "username": cred.username,
            "value": cred.value,
            "source_module": cred.source_module,
            "source_session_id": cred.source_session_id,
            "source_host": cred.source_host,
            "obtained_at": cred.obtained_at.isoformat(),
            "verified": cred.verified,
            "verified_protocols": cred.verified_protocols,
            "admin_on": cred.admin_on,
            "notes": cred.notes,
            "tags": cred.tags,
            "parent_credential_id": cred.parent_credential_id,
        }

    @staticmethod
    def _parse_json_line(
        line: str,
        source_module: str,
        line_num: int,
        path: str,
    ) -> Credential | None:
        """Attempt to parse a single JSON line into a Credential."""
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            logger.warning(
                "Invalid JSON on line %d of %s",
                line_num,
                path,
            )
            return None

        try:
            cred_type = CredentialType(obj.get("type", "plaintext"))
        except ValueError:
            logger.warning(
                "Unknown credential type %r on line %d of %s",
                obj.get("type"),
                line_num,
                path,
            )
            return None

        obtained_at = datetime.now(UTC)
        raw_ts = obj.get("obtained_at")
        if raw_ts:
            with contextlib.suppress(ValueError):
                obtained_at = datetime.fromisoformat(str(raw_ts))

        return Credential(
            type=cred_type,
            domain=obj.get("domain", ""),
            username=obj.get("username", ""),
            value=obj.get("value", ""),
            source_module=obj.get("source_module", source_module),
            source_session_id=obj.get("source_session_id"),
            source_host=obj.get("source_host"),
            obtained_at=obtained_at,
            verified=obj.get("verified", False),
            verified_protocols=obj.get("verified_protocols", []),
            admin_on=obj.get("admin_on", []),
            notes=obj.get("notes", ""),
            tags=obj.get("tags", []),
            parent_credential_id=obj.get("parent_credential_id"),
        )
