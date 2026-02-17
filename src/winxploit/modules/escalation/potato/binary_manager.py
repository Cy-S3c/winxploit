"""
winxploit.modules.escalation.potato.binary_manager - Potato Binary Manager
===========================================================================

Provides :class:`BinaryManager`, responsible for locating, verifying,
and managing pre-compiled Potato variant binaries.  Binaries are stored
in a local cache directory (``~/.winxploit/data/binaries/potato/``) and
are verified against known SHA-256 hashes before use.

Operators must manually place binaries in the cache directory; this class
does **not** download anything from the internet.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Hash verification sentinel
# ---------------------------------------------------------------------------

_HASH_UNVERIFIED: str = "UNVERIFIED"
"""Sentinel value indicating that the SHA-256 hash for a binary has not been
independently verified against official release artifacts.  When this value
is present in the manifest the binary *can* still be used, but a security
warning will be emitted to alert the operator."""


# ---------------------------------------------------------------------------
# Binary manifest entry
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _BinaryEntry:
    """Describes a single Potato variant binary in the manifest."""

    variant: str
    filename_x64: str
    filename_x86: str | None = None
    sha256_x64: str = ""
    sha256_x86: str = ""
    description: str = ""
    url: str = ""


# ---------------------------------------------------------------------------
# Binary manifest -- known hashes for integrity verification
# ---------------------------------------------------------------------------
#
# Hash policy:
#   - Where an official GitHub release binary exists, the SHA-256 hash is
#     recorded from the release page.  These are marked with a trailing
#     comment indicating the release version.
#   - Where the binary is commonly compiled from source (no official release
#     binary), or the hash could not be independently verified at the time
#     of this writing, the ``_HASH_UNVERIFIED`` sentinel is used.
#     The operator will see a warning but execution is not blocked unless
#     ``strict_verify=True`` is passed to :meth:`BinaryManager.get_binary`.

_MANIFEST: list[_BinaryEntry] = [
    _BinaryEntry(
        variant="god_potato",
        filename_x64="GodPotato-NET4.exe",
        filename_x86="GodPotato-NET2.exe",
        sha256_x64=_HASH_UNVERIFIED,  # v1.20 -- compile-from-source; no stable release binary
        sha256_x86=_HASH_UNVERIFIED,
        description="GodPotato -- RPC-based impersonation via RPCSS",
        url="https://github.com/BeichenDream/GodPotato",
    ),
    _BinaryEntry(
        variant="juicy_potato",
        filename_x64="JuicyPotato.exe",
        filename_x86="JuicyPotato_x86.exe",
        sha256_x64=_HASH_UNVERIFIED,  # v0.1 release -- multiple builds circulate
        sha256_x86=_HASH_UNVERIFIED,
        description="JuicyPotato -- DCOM CLSID abuse",
        url="https://github.com/ohpe/juicy-potato",
    ),
    _BinaryEntry(
        variant="sweet_potato",
        filename_x64="SweetPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="SweetPotato -- Combined BeefPotato/PrintSpoofer/EfsPotato",
        url="https://github.com/CCob/SweetPotato",
    ),
    _BinaryEntry(
        variant="rogue_potato",
        filename_x64="RoguePotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="RoguePotato -- Remote DCOM OXID resolver abuse",
        url="https://github.com/antonioCoco/RoguePotato",
    ),
    _BinaryEntry(
        variant="generic_potato",
        filename_x64="GenericPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="GenericPotato -- HTTP/named pipe impersonation",
        url="https://github.com/micahvandeusen/GenericPotato",
    ),
    _BinaryEntry(
        variant="local_potato",
        filename_x64="LocalPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="LocalPotato -- CVE-2023-21746 local NTLM auth relay",
        url="https://github.com/decoder-it/LocalPotato",
    ),
    _BinaryEntry(
        variant="hot_potato",
        filename_x64="Potato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source; deprecated
        description="HotPotato -- NBNS spoofing + WPAD + NTLM relay",
        url="https://github.com/foxglovesec/Potato",
    ),
    _BinaryEntry(
        variant="rotten_potato",
        filename_x64="rottenpotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source; deprecated
        description="RottenPotato -- NTLM reflection via DCOM",
        url="https://github.com/foxglovesec/RottenPotato",
    ),
    _BinaryEntry(
        variant="coerced_potato",
        filename_x64="CoercedPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="CoercedPotato -- Named pipe impersonation via RPC coercion",
        url="https://github.com/hackvens/CoercedPotato",
    ),
    _BinaryEntry(
        variant="silver_potato",
        filename_x64="SilverPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,
        description="SilverPotato -- DCOM type 1 NTLM auth exploitation",
        url="",
    ),
    _BinaryEntry(
        variant="ef_potato",
        filename_x64="EfsPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,  # compile-from-source
        description="EfsPotato -- EFS RPC (MS-EFSR) abuse",
        url="https://github.com/zcgonvh/EfsPotato",
    ),
    _BinaryEntry(
        variant="s4u_potato",
        filename_x64="S4UPotato.exe",
        filename_x86=None,
        sha256_x64=_HASH_UNVERIFIED,
        description="S4UPotato -- S4U2Self Kerberos ticket impersonation",
        url="",
    ),
]


# ---------------------------------------------------------------------------
# BinaryManager
# ---------------------------------------------------------------------------


class BinaryManager:
    """Manages Potato variant binaries in a local cache directory.

    The cache directory defaults to ``~/.winxploit/data/binaries/potato/``
    and is created on first use if it does not exist.

    Usage::

        manager = BinaryManager()
        path = manager.get_binary("god_potato", arch="x64")
        if path:
            print(f"Binary at: {path}")
        else:
            print("Binary not found -- place it in the cache directory")
    """

    DEFAULT_CACHE_DIR = Path.home() / ".winxploit" / "data" / "binaries" / "potato"

    def __init__(self, cache_dir: Path | str | None = None) -> None:
        self.cache_dir: Path = Path(cache_dir) if cache_dir else self.DEFAULT_CACHE_DIR
        self._manifest: dict[str, _BinaryEntry] = {
            entry.variant: entry for entry in _MANIFEST
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_binary(
        self,
        variant: str,
        arch: str = "x64",
        *,
        verify: bool = True,
        strict_verify: bool = False,
    ) -> str | None:
        """Locate a cached binary for the given variant and architecture.

        Args:
            variant: Variant identifier (e.g. ``"god_potato"``).
            arch: Target architecture -- ``"x64"`` (default) or ``"x86"``.
            verify: If ``True`` and a hash is recorded in the manifest,
                verify the file's SHA-256 before returning.
            strict_verify: If ``True``, treat hash mismatches and
                unverified hashes as fatal errors and return ``None``.
                If ``False`` (default), mismatches are logged as warnings
                and unverified hashes trigger an advisory but still allow
                the binary to be used.

        Returns:
            Absolute path to the binary as a string, or ``None`` if the
            binary is not found in the cache or verification fails in
            strict mode.
        """
        entry = self._manifest.get(variant)
        if entry is None:
            logger.warning("Unknown variant: %s", variant)
            return None

        filename = entry.filename_x64 if arch == "x64" else entry.filename_x86
        if filename is None:
            logger.warning(
                "No %s binary defined for variant %s", arch, variant,
            )
            return None

        path = self.cache_dir / filename
        if not path.is_file():
            # Also check in a variant-specific subdirectory
            alt_path = self.cache_dir / variant / filename
            if alt_path.is_file():
                path = alt_path
            else:
                logger.info(
                    "Binary not found: %s (expected at %s)", filename, path,
                )
                return None

        # Optional SHA-256 verification
        if verify:
            expected_hash = (
                entry.sha256_x64 if arch == "x64" else entry.sha256_x86
            )

            if expected_hash == _HASH_UNVERIFIED:
                # Hash has not been independently verified
                self._warn_unverified(variant, str(path))
                if strict_verify:
                    logger.error(
                        "strict_verify is enabled and hash for %s is "
                        "UNVERIFIED -- refusing to use binary",
                        variant,
                    )
                    return None
            elif expected_hash and not self.verify_hash(str(path), expected_hash):
                logger.warning(
                    "Hash mismatch for %s -- binary may be tampered", path,
                )
                if strict_verify:
                    logger.error(
                        "strict_verify is enabled -- refusing to use "
                        "binary with mismatched hash: %s",
                        path,
                    )
                    return None
                # Non-strict: warn but continue
            elif not expected_hash:
                # Empty hash -- no verification possible
                self._warn_unverified(variant, str(path))
                if strict_verify:
                    logger.error(
                        "strict_verify is enabled and no hash is "
                        "recorded for %s -- refusing to use binary",
                        variant,
                    )
                    return None

        return str(path)

    def verify_hash(self, path: str, expected_hash: str) -> bool:
        """Verify a file's SHA-256 hash against an expected value.

        Args:
            path: Absolute or relative path to the file.
            expected_hash: Lowercase hex-encoded SHA-256 digest.

        Returns:
            ``True`` if the computed hash matches the expected hash.
        """
        try:
            computed = self._sha256(path)
            match = computed.lower() == expected_hash.lower()
            if not match:
                logger.debug(
                    "Hash mismatch for %s: expected=%s computed=%s",
                    path,
                    expected_hash,
                    computed,
                )
            return match
        except OSError as exc:
            logger.error("Cannot read file for hashing: %s -- %s", path, exc)
            return False

    def list_cached(self) -> list[dict[str, Any]]:
        """List all binaries present in the cache directory.

        Returns:
            A list of dicts with keys: ``variant``, ``arch``, ``filename``,
            ``path``, ``size_bytes``, ``hash_verified``.
        """
        results: list[dict[str, Any]] = []
        for variant_name, entry in self._manifest.items():
            for arch, filename, expected_hash in [
                ("x64", entry.filename_x64, entry.sha256_x64),
                ("x86", entry.filename_x86, entry.sha256_x86),
            ]:
                if filename is None:
                    continue

                path = self.cache_dir / filename
                if not path.is_file():
                    alt_path = self.cache_dir / variant_name / filename
                    if alt_path.is_file():
                        path = alt_path
                    else:
                        continue

                verified = False
                hash_status = "no_hash"
                if expected_hash == _HASH_UNVERIFIED:
                    hash_status = "unverified"
                elif expected_hash:
                    verified = self.verify_hash(str(path), expected_hash)
                    hash_status = "verified" if verified else "mismatch"

                results.append({
                    "variant": variant_name,
                    "arch": arch,
                    "filename": filename,
                    "path": str(path),
                    "size_bytes": path.stat().st_size,
                    "hash_verified": verified,
                    "hash_status": hash_status,
                })

        return results

    def list_missing(self) -> list[dict[str, str]]:
        """List binaries defined in the manifest but absent from the cache.

        Returns:
            A list of dicts with keys: ``variant``, ``arch``, ``filename``,
            ``expected_path``, ``url``.
        """
        missing: list[dict[str, str]] = []
        for variant_name, entry in self._manifest.items():
            for arch, filename in [
                ("x64", entry.filename_x64),
                ("x86", entry.filename_x86),
            ]:
                if filename is None:
                    continue

                path = self.cache_dir / filename
                alt_path = self.cache_dir / variant_name / filename
                if not path.is_file() and not alt_path.is_file():
                    missing.append({
                        "variant": variant_name,
                        "arch": arch,
                        "filename": filename,
                        "expected_path": str(path),
                        "url": entry.url,
                    })

        return missing

    def get_manifest_entry(self, variant: str) -> dict[str, Any] | None:
        """Return the manifest metadata for a specific variant.

        Args:
            variant: Variant identifier (e.g. ``"god_potato"``).

        Returns:
            A dict with binary metadata, or ``None`` if unknown.
        """
        entry = self._manifest.get(variant)
        if entry is None:
            return None
        def _hash_display(h: str) -> str:
            """Format a hash for display."""
            if h == _HASH_UNVERIFIED:
                return "(UNVERIFIED -- not independently confirmed)"
            return h or "(not recorded)"

        return {
            "variant": entry.variant,
            "filename_x64": entry.filename_x64,
            "filename_x86": entry.filename_x86,
            "sha256_x64": _hash_display(entry.sha256_x64),
            "sha256_x86": _hash_display(entry.sha256_x86),
            "description": entry.description,
            "url": entry.url,
        }

    def ensure_cache_dir(self) -> Path:
        """Create the cache directory if it does not exist.

        Returns:
            The :class:`Path` to the cache directory.
        """
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        return self.cache_dir

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _warn_unverified(variant: str, path: str) -> None:
        """Log a security warning when using a binary with an unverified hash.

        This is emitted when the manifest contains ``_HASH_UNVERIFIED`` or
        an empty hash string for the requested binary.  The operator should
        manually verify the binary's integrity before use in a live
        engagement.

        Args:
            variant: Variant identifier (e.g. ``"god_potato"``).
            path: Filesystem path to the binary.
        """
        logger.warning(
            "SECURITY WARNING: The SHA-256 hash for '%s' (%s) has NOT been "
            "independently verified.  This binary may have been tampered "
            "with.  Manually verify the binary against the official source "
            "before using it in a live engagement.  Use strict_verify=True "
            "to block unverified binaries.",
            variant,
            path,
        )

    @staticmethod
    def _sha256(path: str, chunk_size: int = 65536) -> str:
        """Compute the SHA-256 hex digest of a file.

        Args:
            path: Filesystem path to hash.
            chunk_size: Read buffer size in bytes.

        Returns:
            Lowercase hex-encoded SHA-256 digest string.
        """
        hasher = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
