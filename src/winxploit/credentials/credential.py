"""
winxploit.credentials.credential - Credential Data Objects
===========================================================

Defines the :class:`CredentialType` enumeration and the :class:`Credential`
dataclass that together represent every credential artefact the framework
can capture, store, convert, or relay.

Design decisions
----------------
* Dataclass with ``slots=True`` for memory efficiency when thousands of
  credentials are loaded from large engagements.
* ``__eq__`` and ``__hash__`` are *not* overridden -- identity is by ``id``
  field, and semantic deduplication is handled by :meth:`matches`.
* ``value`` stores the raw secret material (password, hash, path to ticket
  file, etc.).  The exact semantics depend on :attr:`type`.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Self


class CredentialType(Enum):
    """Enumeration of credential types supported by the framework.

    Each member value is a stable, lowercase identifier used for
    serialisation and display.
    """

    PLAINTEXT = "plaintext"
    NTLM_HASH = "ntlm_hash"
    KERBEROS_TGT = "kerberos_tgt"
    KERBEROS_TGS = "kerberos_tgs"
    NET_NTLMV1 = "net_ntlmv1"
    NET_NTLMV2 = "net_ntlmv2"
    CERTIFICATE = "certificate"
    SSH_KEY = "ssh_key"
    AES128_KEY = "aes128_key"
    AES256_KEY = "aes256_key"
    DPAPI_MASTERKEY = "dpapi_masterkey"


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_EMPTY_LM: str = "aad3b435b51404eeaad3b435b51404ee"
"""LM hash of an empty/disabled password -- used as placeholder in LM:NT pairs."""

_MASK_CHAR: str = "*"
_MASK_LEN: int = 8

# Regex for a 32-character hex string (NT hash, LM hash, AES-128 key)
_HEX32_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{32}$")


@dataclass(slots=True)
class Credential:
    """A single credential captured or imported during an engagement.

    Parameters
    ----------
    type:
        The kind of secret material stored in ``value``.
    domain:
        Windows domain or workgroup (e.g. ``"CORP"``).  Empty string when
        not applicable.
    username:
        Account name (``"Administrator"``, ``"svc_sql$"``, ...).
    value:
        The secret: a password, hex hash, file path to ticket / cert / key,
        or a Net-NTLMv2 response string, depending on ``type``.
    id:
        Database primary key.  ``None`` until persisted.
    source_module:
        Fully qualified module name that produced this credential
        (e.g. ``"harvest/mimikatz/logonpasswords"``).
    source_session_id:
        Session through which the credential was obtained.
    source_host:
        IP or hostname of the machine the credential was harvested from.
    obtained_at:
        UTC timestamp of acquisition.
    verified:
        ``True`` once the credential has been successfully used to
        authenticate against at least one target.
    verified_protocols:
        Protocols (``"SMB"``, ``"WinRM"``, ``"LDAP"``, ...) against which
        the credential authenticated successfully.
    admin_on:
        Host IPs / hostnames where this credential grants local-admin
        privileges.
    notes:
        Free-form operator notes.
    tags:
        Arbitrary tags for grouping/filtering (``["DA", "service_account"]``).
    parent_credential_id:
        If this credential was *derived* from another (e.g. cracking an
        NTLM hash yielded the plaintext), this field points back to the
        parent, forming a provenance chain.
    """

    # Required fields --------------------------------------------------
    type: CredentialType
    domain: str = ""
    username: str = ""
    value: str = ""

    # Auto-assigned on persistence -------------------------------------
    id: int | None = None

    # Provenance -------------------------------------------------------
    source_module: str | None = None
    source_session_id: int | None = None
    source_host: str | None = None
    obtained_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    parent_credential_id: int | None = None

    # Verification state -----------------------------------------------
    verified: bool = False
    verified_protocols: list[str] = field(default_factory=list)
    admin_on: list[str] = field(default_factory=list)

    # Operator metadata ------------------------------------------------
    notes: str = ""
    tags: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    # Formatting helpers
    # ------------------------------------------------------------------

    def to_impacket_format(self) -> str:
        """Return a string usable with Impacket scripts.

        Formats
        -------
        * ``PLAINTEXT``  -> ``"domain/user:password"``
        * ``NTLM_HASH``  -> ``"domain/user -hashes LM:NT"``
        * ``AES256_KEY`` / ``AES128_KEY`` -> ``"domain/user -aesKey <key>"``
        * Others          -> ``"domain/user"`` (no inline secret)

        Returns
        -------
        str
            Impacket-compatible credential string.
        """
        prefix = self._domain_user_prefix("/")

        if self.type is CredentialType.PLAINTEXT:
            return f"{prefix}:{self.value}"

        if self.type is CredentialType.NTLM_HASH:
            lm_nt = self._normalise_ntlm_value()
            return f"{prefix} -hashes {lm_nt}"

        if self.type in (CredentialType.AES128_KEY, CredentialType.AES256_KEY):
            return f"{prefix} -aesKey {self.value}"

        if self.type in (CredentialType.KERBEROS_TGT, CredentialType.KERBEROS_TGS):
            return f"{prefix} -k -no-pass"

        return prefix

    def to_nxc_format(self) -> str:
        """Return a NetExec-style CLI fragment.

        Examples
        --------
        * ``PLAINTEXT`` -> ``"-d CORP -u admin -p Password1"``
        * ``NTLM_HASH`` -> ``"-d CORP -u admin -H <NT>"``

        Returns
        -------
        str
            NetExec-compatible argument string.
        """
        parts: list[str] = []
        if self.domain:
            parts.extend(["-d", self.domain])
        parts.extend(["-u", self.username])

        if self.type is CredentialType.PLAINTEXT:
            parts.extend(["-p", self.value])
        elif self.type is CredentialType.NTLM_HASH:
            nt_hash = self._extract_nt_hash()
            parts.extend(["-H", nt_hash])
        elif self.type in (CredentialType.AES128_KEY, CredentialType.AES256_KEY):
            parts.extend(["--aesKey", self.value])
        elif self.type in (CredentialType.KERBEROS_TGT, CredentialType.KERBEROS_TGS):
            parts.extend(["-k", "--no-pass"])
        else:
            parts.extend(["-p", self.value])

        return " ".join(parts)

    def to_display(self) -> str:
        """Return a human-readable one-liner with a masked secret.

        The secret is replaced by ``"********"`` unless it is a file path
        (tickets, certs, keys), in which case the basename is shown.
        """
        cred_type_label = self.type.value.upper().replace("_", " ")
        identity = self._domain_user_prefix("\\")
        masked = self._masked_value()
        verified_tag = " [VERIFIED]" if self.verified else ""
        return f"[{cred_type_label}] {identity} : {masked}{verified_tag}"

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def matches(self, other: Credential) -> bool:
        """Semantic deduplication check.

        Two credentials are considered duplicates when they share the same
        *type*, *domain* (case-insensitive), *username* (case-insensitive),
        and *value* (exact for hashes, case-insensitive for plaintext).

        Parameters
        ----------
        other:
            The credential to compare against.

        Returns
        -------
        bool
            ``True`` if ``self`` and ``other`` represent the same secret.
        """
        if self.type is not other.type:
            return False
        if self.domain.upper() != other.domain.upper():
            return False
        if self.username.upper() != other.username.upper():
            return False

        # Case-insensitive comparison for plaintext passwords; exact for
        # hashes (hex is case-insensitive anyway, but normalise to lower).
        if self.type is CredentialType.PLAINTEXT:
            return self.value == other.value
        return self.value.lower() == other.value.lower()

    # ------------------------------------------------------------------
    # Dataclass utilities
    # ------------------------------------------------------------------

    def clone(self, **overrides: object) -> Self:
        """Create a shallow copy, optionally overriding fields.

        Parameters
        ----------
        **overrides:
            Field names and their replacement values.

        Returns
        -------
        Credential
            A new :class:`Credential` with the specified fields replaced.
        """
        from dataclasses import fields as dc_fields

        kwargs = {f.name: getattr(self, f.name) for f in dc_fields(self)}
        kwargs.update(overrides)
        return type(self)(**kwargs)  # type: ignore[arg-type]

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _domain_user_prefix(self, separator: str) -> str:
        """Build ``domain<sep>user`` or just ``user``."""
        if self.domain:
            return f"{self.domain}{separator}{self.username}"
        return self.username

    def _normalise_ntlm_value(self) -> str:
        """Ensure the stored NTLM value is in ``LM:NT`` format."""
        val = self.value.strip().lower()
        if ":" in val:
            # Already LM:NT
            return val
        # NT-only hash -- prepend empty LM
        return f"{_EMPTY_LM}:{val}"

    def _extract_nt_hash(self) -> str:
        """Extract the NT portion from an ``LM:NT`` or NT-only value."""
        val = self.value.strip().lower()
        if ":" in val:
            return val.split(":", 1)[1]
        return val

    def _masked_value(self) -> str:
        """Return a masked representation of the secret value."""
        if self.type in (
            CredentialType.KERBEROS_TGT,
            CredentialType.KERBEROS_TGS,
            CredentialType.CERTIFICATE,
            CredentialType.SSH_KEY,
        ):
            # Show file basename instead of masking
            import os

            return os.path.basename(self.value) if self.value else "<empty>"

        if not self.value:
            return "<empty>"

        if self.type is CredentialType.NTLM_HASH:
            nt = self._extract_nt_hash()
            if len(nt) > 8:
                return f"{nt[:4]}{'*' * (len(nt) - 8)}{nt[-4:]}"
            return _MASK_CHAR * _MASK_LEN

        # Generic masking: show first two and last two characters
        if len(self.value) > 4:
            return f"{self.value[:2]}{_MASK_CHAR * _MASK_LEN}{self.value[-2:]}"
        return _MASK_CHAR * _MASK_LEN

    def __repr__(self) -> str:
        return (
            f"Credential(id={self.id!r}, type={self.type.value!r}, "
            f"domain={self.domain!r}, username={self.username!r}, "
            f"verified={self.verified!r})"
        )
