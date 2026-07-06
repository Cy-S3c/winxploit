"""
winxploit.relay.capture - Net-NTLM Hash Capture & Storage
===========================================================

Captures and stores Net-NTLMv1 and Net-NTLMv2 hashes from relay attempts.
Provides export functionality compatible with hashcat and John the Ripper,
and integration with the Winxploit credential store.

Hash formats:

- **Net-NTLMv2** (hashcat mode 5600)::

    user::domain:challenge:response:blob

- **Net-NTLMv1** (hashcat mode 5500)::

    user::domain:lm_response:ntlm_response:challenge

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# NetNTLMVersion enum
# ---------------------------------------------------------------------------


class NetNTLMVersion(StrEnum):
    """Net-NTLM hash version."""

    NTLMv1 = "net-ntlmv1"
    NTLMv2 = "net-ntlmv2"


# ---------------------------------------------------------------------------
# NetNTLMHash
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class NetNTLMHash:
    """A captured Net-NTLM hash with metadata.

    Attributes:
        hash_type:         NTLMv1 or NTLMv2.
        username:          Authenticating user.
        domain:            User's domain.
        server_challenge:  Server challenge (hex string).
        ntlm_response:    NTLM response (hex string).
        lm_response:      LM response (hex string, NTLMv1 only).
        blob:             NTLMv2 blob (hex string, NTLMv2 only).
        raw_hash:         Full hash string in hashcat-compatible format.
        source_ip:        IP address the authentication came from.
        timestamp:        When the hash was captured.
    """

    hash_type: NetNTLMVersion
    username: str = ""
    domain: str = ""
    server_challenge: str = ""
    ntlm_response: str = ""
    lm_response: str = ""
    blob: str = ""
    raw_hash: str = ""
    source_ip: str = ""
    timestamp: float = field(default_factory=time.time)

    @property
    def hashcat_mode(self) -> int:
        """Return the hashcat mode number for this hash type."""
        if self.hash_type == NetNTLMVersion.NTLMv2:
            return 5600
        return 5500

    @property
    def hashcat_format(self) -> str:
        """Return the hash in hashcat-compatible format.

        NTLMv2 (mode 5600)::

            user::domain:challenge:ntlm_response:blob

        NTLMv1 (mode 5500)::

            user::domain:lm_response:ntlm_response:challenge
        """
        if self.raw_hash:
            return self.raw_hash

        if self.hash_type == NetNTLMVersion.NTLMv2:
            return (
                f"{self.username}::{self.domain}:"
                f"{self.server_challenge}:"
                f"{self.ntlm_response}:"
                f"{self.blob}"
            )
        else:
            return (
                f"{self.username}::{self.domain}:"
                f"{self.lm_response}:"
                f"{self.ntlm_response}:"
                f"{self.server_challenge}"
            )

    @property
    def john_format(self) -> str:
        """Return the hash in John the Ripper format.

        John uses the same format as hashcat for Net-NTLM hashes,
        prefixed with ``$NETNTLMv2$`` or ``$NETNTLMv1$``.
        """
        if self.hash_type == NetNTLMVersion.NTLMv2:
            return (
                f"{self.username}::$NETNTLMv2${self.domain}$"
                f"{self.server_challenge}${self.ntlm_response}"
                f"{self.blob}"
            )
        else:
            return (
                f"{self.username}::$NETNTLMv1${self.domain}$"
                f"{self.lm_response}${self.ntlm_response}"
                f"${self.server_challenge}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "hash_type": self.hash_type.value,
            "username": self.username,
            "domain": self.domain,
            "server_challenge": self.server_challenge,
            "ntlm_response": self.ntlm_response,
            "lm_response": self.lm_response,
            "blob": self.blob,
            "raw_hash": self.raw_hash,
            "source_ip": self.source_ip,
            "timestamp": self.timestamp,
            "hashcat_mode": self.hashcat_mode,
            "hashcat_format": self.hashcat_format,
        }


# ---------------------------------------------------------------------------
# HashCapture
# ---------------------------------------------------------------------------


class HashCapture:
    """Stores captured Net-NTLMv1 and Net-NTLMv2 hashes.

    Provides deduplication, export to hashcat/john formats, and
    integration with the Winxploit credential store.

    Usage::

        capture = HashCapture()
        capture.add_hash(
            hash_type=NetNTLMVersion.NTLMv2,
            username="Administrator",
            domain="CORP",
            server_challenge="1122334455667788",
            ntlm_response="aabbccdd...",
            blob="0101000000000000...",
        )
        capture.export_hashcat("/tmp/hashes.txt")
    """

    def __init__(self) -> None:
        self._hashes: list[NetNTLMHash] = []
        self._seen: set[str] = set()  # Dedup by raw_hash

    def __len__(self) -> int:
        return len(self._hashes)

    def __iter__(self):
        return iter(self._hashes)

    @property
    def hashes(self) -> list[NetNTLMHash]:
        """All captured hashes."""
        return list(self._hashes)

    @property
    def ntlmv1_hashes(self) -> list[NetNTLMHash]:
        """Only Net-NTLMv1 hashes."""
        return [h for h in self._hashes if h.hash_type == NetNTLMVersion.NTLMv1]

    @property
    def ntlmv2_hashes(self) -> list[NetNTLMHash]:
        """Only Net-NTLMv2 hashes."""
        return [h for h in self._hashes if h.hash_type == NetNTLMVersion.NTLMv2]

    # ------------------------------------------------------------------
    # Adding hashes
    # ------------------------------------------------------------------

    def add_hash(
        self,
        hash_type: NetNTLMVersion,
        username: str,
        domain: str,
        server_challenge: str,
        ntlm_response: str,
        lm_response: str = "",
        blob: str = "",
        source_ip: str = "",
    ) -> NetNTLMHash | None:
        """Add a captured Net-NTLM hash from individual components.

        The hash is deduplicated by its hashcat-format string.

        Args:
            hash_type:         NTLMv1 or NTLMv2.
            username:          Authenticating user.
            domain:            User's domain.
            server_challenge:  Server challenge (hex).
            ntlm_response:    NTLM response (hex).
            lm_response:      LM response (hex, NTLMv1).
            blob:             NTLMv2 blob (hex, NTLMv2).
            source_ip:        Source IP address.

        Returns:
            The :class:`NetNTLMHash` if added, ``None`` if duplicate.
        """
        h = NetNTLMHash(
            hash_type=hash_type,
            username=username,
            domain=domain,
            server_challenge=server_challenge,
            ntlm_response=ntlm_response,
            lm_response=lm_response,
            blob=blob,
            source_ip=source_ip,
        )

        return self._store(h)

    def add_hash_raw(
        self,
        hash_type: NetNTLMVersion,
        raw_hash: str,
        username: str = "",
        domain: str = "",
        source_ip: str = "",
    ) -> NetNTLMHash | None:
        """Add a captured Net-NTLM hash from a raw hash string.

        The raw hash should be in hashcat-compatible format:

        - NTLMv2: ``user::domain:challenge:response:blob``
        - NTLMv1: ``user::domain:lm_response:ntlm_response:challenge``

        Args:
            hash_type:   NTLMv1 or NTLMv2.
            raw_hash:    Full hash string.
            username:    Override username (extracted from hash if empty).
            domain:      Override domain (extracted from hash if empty).
            source_ip:   Source IP address.

        Returns:
            The :class:`NetNTLMHash` if added, ``None`` if duplicate.
        """
        # Parse components from the raw hash string
        parsed_user, parsed_domain = username, domain
        server_challenge = ""
        ntlm_response = ""
        lm_response = ""
        blob = ""

        parts = raw_hash.split(":")
        if len(parts) >= 6:
            if not parsed_user:
                parsed_user = parts[0]
            # parts[1] is empty (between :: )
            if not parsed_domain:
                parsed_domain = parts[2]

            if hash_type == NetNTLMVersion.NTLMv2:
                server_challenge = parts[3]
                ntlm_response = parts[4]
                blob = parts[5]
            else:
                lm_response = parts[3]
                ntlm_response = parts[4]
                server_challenge = parts[5]

        h = NetNTLMHash(
            hash_type=hash_type,
            username=parsed_user,
            domain=parsed_domain,
            server_challenge=server_challenge,
            ntlm_response=ntlm_response,
            lm_response=lm_response,
            blob=blob,
            raw_hash=raw_hash,
            source_ip=source_ip,
        )

        return self._store(h)

    def _store(self, h: NetNTLMHash) -> NetNTLMHash | None:
        """Store a hash with deduplication."""
        key = h.hashcat_format
        if key in self._seen:
            logger.debug("Duplicate hash skipped: %s\\%s", h.domain, h.username)
            return None

        self._seen.add(key)
        self._hashes.append(h)
        logger.info(
            "Captured %s hash: %s\\%s from %s",
            h.hash_type.value,
            h.domain,
            h.username,
            h.source_ip,
        )
        return h

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def export_hashcat(self, output_file: str | Path) -> int:
        """Export all hashes in hashcat format.

        NTLMv2 hashes are exported with mode 5600, NTLMv1 with mode 5500.

        Args:
            output_file: Path to the output file.

        Returns:
            Number of hashes written.
        """
        output_path = Path(output_file)
        count = 0

        with output_path.open("w") as fh:
            for h in self._hashes:
                fh.write(h.hashcat_format + "\n")
                count += 1

        logger.info("Exported %d hashes to %s (hashcat format)", count, output_path)
        return count

    def export_john(self, output_file: str | Path) -> int:
        """Export all hashes in John the Ripper format.

        Args:
            output_file: Path to the output file.

        Returns:
            Number of hashes written.
        """
        output_path = Path(output_file)
        count = 0

        with output_path.open("w") as fh:
            for h in self._hashes:
                fh.write(h.john_format + "\n")
                count += 1

        logger.info("Exported %d hashes to %s (john format)", count, output_path)
        return count

    def export_hashcat_by_type(
        self, output_dir: str | Path,
    ) -> dict[str, int]:
        """Export hashes separated by type into individual files.

        Creates ``ntlmv1.txt`` (mode 5500) and ``ntlmv2.txt`` (mode 5600)
        in the specified directory.

        Args:
            output_dir: Directory to write hash files to.

        Returns:
            Dict mapping filename to count of hashes written.
        """
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)

        results: dict[str, int] = {}

        v1_hashes = self.ntlmv1_hashes
        if v1_hashes:
            v1_path = out / "ntlmv1_5500.txt"
            with v1_path.open("w") as fh:
                for h in v1_hashes:
                    fh.write(h.hashcat_format + "\n")
            results[str(v1_path)] = len(v1_hashes)

        v2_hashes = self.ntlmv2_hashes
        if v2_hashes:
            v2_path = out / "ntlmv2_5600.txt"
            with v2_path.open("w") as fh:
                for h in v2_hashes:
                    fh.write(h.hashcat_format + "\n")
            results[str(v2_path)] = len(v2_hashes)

        return results

    # ------------------------------------------------------------------
    # Integration with credential store
    # ------------------------------------------------------------------

    def to_credential_infos(self) -> list[dict[str, Any]]:
        """Convert captured hashes to credential info dicts.

        Suitable for feeding into
        :meth:`winxploit.credentials.store.CredentialStore.add`.

        Returns:
            List of dicts with ``cred_type``, ``domain``, ``username``,
            ``value``, ``source`` keys.
        """
        creds: list[dict[str, Any]] = []
        for h in self._hashes:
            creds.append({
                "cred_type": h.hash_type.value,
                "domain": h.domain,
                "username": h.username,
                "value": h.hashcat_format,
                "source": f"ntlm_relay_capture:{h.source_ip}",
            })
        return creds

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        """Return a summary of captured hashes."""
        unique_users: set[str] = set()
        unique_domains: set[str] = set()
        for h in self._hashes:
            unique_users.add(f"{h.domain}\\{h.username}")
            unique_domains.add(h.domain)

        return {
            "total": len(self._hashes),
            "ntlmv1": len(self.ntlmv1_hashes),
            "ntlmv2": len(self.ntlmv2_hashes),
            "unique_users": sorted(unique_users),
            "unique_domains": sorted(unique_domains),
        }

    def __repr__(self) -> str:
        return (
            f"<HashCapture total={len(self._hashes)} "
            f"v1={len(self.ntlmv1_hashes)} "
            f"v2={len(self.ntlmv2_hashes)}>"
        )
