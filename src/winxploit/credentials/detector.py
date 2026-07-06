"""
winxploit.credentials.detector - Credential Format Auto-Detection
=================================================================

Provides :class:`CredentialDetector` with static methods for:

* **Type detection** from a raw string (password, hash, ticket path, etc.).
* **String parsing** of common credential-line formats used by Impacket,
  NetExec, Hashcat, Responder, and manual input.

All detection logic is regex-based with deterministic priority ordering --
more specific patterns are tested before less specific ones.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import os
import re
from typing import Any

from winxploit.credentials.credential import Credential, CredentialType

# ---------------------------------------------------------------------------
# Compiled patterns (module-level for performance)
# ---------------------------------------------------------------------------

# LM:NT format -- two 32-char hex strings separated by a colon
_LM_NT_RE: re.Pattern[str] = re.compile(
    r"^([0-9a-fA-F]{32}):([0-9a-fA-F]{32})$"
)

# Standalone 32-char hex string (could be NT hash or AES-128 key)
_HEX32_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{32}$")

# 64-char hex string -> AES-256 key
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")

# Net-NTLMv2 response: user::domain:challenge:response:blob
# Minimal match: at least 5 colon-separated fields, field 4+ is hex
_NET_NTLMV2_RE: re.Pattern[str] = re.compile(
    r"^[^:]+::[^:]*:[0-9a-fA-F]+:[0-9a-fA-F]+:[0-9a-fA-F]+$"
)

# Net-NTLMv1 response: user::domain:LMresp:NTresp:challenge
_NET_NTLMV1_RE: re.Pattern[str] = re.compile(
    r"^[^:]+::[^:]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]+$"
)

# DPAPI masterkey -- 128-char hex
_HEX128_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{128}$")

# File extension patterns
_CCACHE_EXT_RE: re.Pattern[str] = re.compile(r"\.ccache$", re.IGNORECASE)
_KIRBI_EXT_RE: re.Pattern[str] = re.compile(r"\.kirbi$", re.IGNORECASE)
_PFX_EXT_RE: re.Pattern[str] = re.compile(r"\.(pfx|p12)$", re.IGNORECASE)
_PEM_CERT_EXT_RE: re.Pattern[str] = re.compile(r"\.(pem|crt|cer)$", re.IGNORECASE)
_SSH_KEY_PATTERNS: tuple[str, ...] = (
    "id_rsa",
    "id_ecdsa",
    "id_ed25519",
    "id_dsa",
    ".pem",
)

# Credential string formats ------------------------------------------------

# domain/user:password  or  domain/user%password
_SLASH_CRED_RE: re.Pattern[str] = re.compile(
    r"^(?P<domain>[^/\\:]+)/(?P<user>[^:%]+)[:%](?P<secret>.+)$"
)

# domain\user:password
_BACKSLASH_CRED_RE: re.Pattern[str] = re.compile(
    r"^(?P<domain>[^/\\:]+)\\(?P<user>[^:]+):(?P<secret>.+)$"
)

# domain/user -hashes LM:NT
_HASHES_CRED_RE: re.Pattern[str] = re.compile(
    r"^(?:(?P<domain>[^/\\]+)[/\\])?(?P<user>\S+)\s+-hashes\s+"
    r"(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32})$"
)

# domain/user -aesKey <hex>
_AESKEY_CRED_RE: re.Pattern[str] = re.compile(
    r"^(?:(?P<domain>[^/\\]+)[/\\])?(?P<user>\S+)\s+-aesKey\s+"
    r"(?P<key>[0-9a-fA-F]{32,64})$"
)

# user:password (no domain)
_SIMPLE_CRED_RE: re.Pattern[str] = re.compile(
    r"^(?P<user>[^:/\\@]+):(?P<secret>.+)$"
)

# domain/user@host (no secret -- identity only)
_IDENTITY_RE: re.Pattern[str] = re.compile(
    r"^(?:(?P<domain>[^/\\]+)[/\\])?(?P<user>[^@]+)@(?P<host>.+)$"
)


class CredentialDetector:
    """Auto-detect credential type from raw string input.

    All methods are static -- no instance state is required.
    """

    @staticmethod
    def detect(raw_value: str) -> tuple[CredentialType, dict[str, Any]]:
        """Detect the credential type from a raw string.

        Detection is performed in specificity order:

        1. Net-NTLMv1 / v2 response strings (most structure).
        2. File paths with known extensions (``.ccache``, ``.kirbi``,
           ``.pfx``, SSH key names).
        3. DPAPI masterkey (128-char hex).
        4. AES-256 key (64-char hex).
        5. LM:NT hash pair (two 32-char hex strings with colon).
        6. Standalone 32-char hex (ambiguous -- NT hash preferred over
           AES-128, but the ``components`` dict flags both).
        7. Fall-through: ``PLAINTEXT``.

        Parameters
        ----------
        raw_value:
            The raw secret string to classify.

        Returns
        -------
        tuple[CredentialType, dict[str, Any]]
            A ``(type, components)`` pair.  The *components* dict always
            contains at minimum ``{"value": raw_value}`` plus type-specific
            keys (e.g. ``lm``, ``nt`` for NTLM hashes).
        """
        value = raw_value.strip()
        components: dict[str, Any] = {"value": value}

        # 1. Net-NTLMv1
        if _NET_NTLMV1_RE.match(value):
            parts = value.split(":")
            components.update(
                username=parts[0],
                domain=parts[2],
                lm_response=parts[3],
                nt_response=parts[4],
                challenge=parts[5] if len(parts) > 5 else "",
            )
            return CredentialType.NET_NTLMV1, components

        # 2. Net-NTLMv2
        if _NET_NTLMV2_RE.match(value):
            parts = value.split(":")
            components.update(
                username=parts[0],
                domain=parts[2],
                challenge=parts[3],
                nt_proof=parts[4],
                blob=parts[5] if len(parts) > 5 else "",
            )
            return CredentialType.NET_NTLMV2, components

        # 3. File-path based detection
        if os.sep in value or value.startswith("/") or value.startswith("~"):
            detected = CredentialDetector._detect_file_type(value)
            if detected is not None:
                components["path"] = value
                return detected, components

        # Also detect Windows-style paths (even though we run on Linux,
        # operators may paste Windows paths)
        if "\\" in value and ("." in value.split("\\")[-1]):
            detected = CredentialDetector._detect_file_type(value)
            if detected is not None:
                components["path"] = value
                return detected, components

        # 4. DPAPI masterkey (128-char hex)
        if _HEX128_RE.match(value):
            return CredentialType.DPAPI_MASTERKEY, components

        # 5. AES-256 key (64-char hex)
        if _HEX64_RE.match(value):
            return CredentialType.AES256_KEY, components

        # 6. LM:NT pair
        m = _LM_NT_RE.match(value)
        if m:
            components["lm"] = m.group(1).lower()
            components["nt"] = m.group(2).lower()
            return CredentialType.NTLM_HASH, components

        # 7. Standalone 32-char hex -> NT hash (most common interpretation)
        if _HEX32_RE.match(value):
            components["nt"] = value.lower()
            components["ambiguous"] = True  # Could also be AES-128
            return CredentialType.NTLM_HASH, components

        # 8. Fallthrough -> plaintext
        return CredentialType.PLAINTEXT, components

    @staticmethod
    def parse_credential_string(cred_string: str) -> Credential:
        """Parse common credential-line formats into a :class:`Credential`.

        Supported formats:

        * ``"domain/user:password"``
        * ``"domain/user%password"``
        * ``"domain\\user:password"``
        * ``"user:password"``
        * ``"domain/user -hashes LM:NT"``
        * ``"domain/user -aesKey <hex>"``
        * ``"domain/user@host"`` (identity only, empty value)

        Parameters
        ----------
        cred_string:
            A single credential string.

        Returns
        -------
        Credential
            A :class:`Credential` populated from the parsed fields.

        Raises
        ------
        ValueError
            If the string does not match any recognised format.
        """
        line = cred_string.strip()

        # -hashes format
        m = _HASHES_CRED_RE.match(line)
        if m:
            lm_hash = m.group("lm").lower()
            nt_hash = m.group("nt").lower()
            return Credential(
                type=CredentialType.NTLM_HASH,
                domain=m.group("domain") or "",
                username=m.group("user"),
                value=f"{lm_hash}:{nt_hash}",
            )

        # -aesKey format
        m = _AESKEY_CRED_RE.match(line)
        if m:
            key = m.group("key").lower()
            ctype = (
                CredentialType.AES256_KEY if len(key) == 64 else CredentialType.AES128_KEY
            )
            return Credential(
                type=ctype,
                domain=m.group("domain") or "",
                username=m.group("user"),
                value=key,
            )

        # domain/user:password  or  domain/user%password
        m = _SLASH_CRED_RE.match(line)
        if m:
            secret = m.group("secret")
            cred_type, _ = CredentialDetector.detect(secret)
            return Credential(
                type=cred_type,
                domain=m.group("domain"),
                username=m.group("user"),
                value=secret,
            )

        # domain\user:password
        m = _BACKSLASH_CRED_RE.match(line)
        if m:
            secret = m.group("secret")
            cred_type, _ = CredentialDetector.detect(secret)
            return Credential(
                type=cred_type,
                domain=m.group("domain"),
                username=m.group("user"),
                value=secret,
            )

        # domain/user@host (identity only)
        m = _IDENTITY_RE.match(line)
        if m:
            return Credential(
                type=CredentialType.PLAINTEXT,
                domain=m.group("domain") or "",
                username=m.group("user"),
                value="",
                source_host=m.group("host"),
            )

        # user:password (no domain)
        m = _SIMPLE_CRED_RE.match(line)
        if m:
            secret = m.group("secret")
            cred_type, _ = CredentialDetector.detect(secret)
            return Credential(
                type=cred_type,
                domain="",
                username=m.group("user"),
                value=secret,
            )

        raise ValueError(
            f"Unrecognised credential format: {line[:80]!r}"
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _detect_file_type(path: str) -> CredentialType | None:
        """Classify a file path by extension to a credential type."""
        lower = path.lower()
        basename = os.path.basename(lower)

        if _CCACHE_EXT_RE.search(lower) or _KIRBI_EXT_RE.search(lower):
            # Heuristic: TGT files are usually named with "krbtgt" or the
            # principal; TGS with a service name.  Default to TGT.
            if "tgs" in basename or "http" in basename or "cifs" in basename or "mssql" in basename:
                return CredentialType.KERBEROS_TGS
            return CredentialType.KERBEROS_TGT

        if _PFX_EXT_RE.search(lower) or _PEM_CERT_EXT_RE.search(lower):
            return CredentialType.CERTIFICATE

        for pattern in _SSH_KEY_PATTERNS:
            if pattern in basename:
                # Avoid false-positive on .pem certs (already handled above)
                if pattern == ".pem" and _PEM_CERT_EXT_RE.search(lower):
                    continue
                return CredentialType.SSH_KEY

        return None
