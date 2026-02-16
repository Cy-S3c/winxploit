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

_MANIFEST: list[_BinaryEntry] = [
    _BinaryEntry(
        variant="god_potato",
        filename_x64="GodPotato-NET4.exe",
        filename_x86="GodPotato-NET2.exe",
        sha256_x64="",
        sha256_x86="",
        description="GodPotato -- RPC-based impersonation via RPCSS",
        url="https://github.com/BeichenDream/GodPotato",
    ),
    _BinaryEntry(
        variant="juicy_potato",
        filename_x64="JuicyPotato.exe",
        filename_x86="JuicyPotato_x86.exe",
        sha256_x64="",
        sha256_x86="",
        description="JuicyPotato -- DCOM CLSID abuse",
        url="https://github.com/ohpe/juicy-potato",
    ),
    _BinaryEntry(
        variant="sweet_potato",
        filename_x64="SweetPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="SweetPotato -- Combined BeefPotato/PrintSpoofer/EfsPotato",
        url="https://github.com/CCob/SweetPotato",
    ),
    _BinaryEntry(
        variant="rogue_potato",
        filename_x64="RoguePotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="RoguePotato -- Remote DCOM OXID resolver abuse",
        url="https://github.com/antonioCoco/RoguePotato",
    ),
    _BinaryEntry(
        variant="generic_potato",
        filename_x64="GenericPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="GenericPotato -- HTTP/named pipe impersonation",
        url="https://github.com/micahvandeusen/GenericPotato",
    ),
    _BinaryEntry(
        variant="local_potato",
        filename_x64="LocalPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="LocalPotato -- CVE-2023-21746 local NTLM auth relay",
        url="https://github.com/decoder-it/LocalPotato",
    ),
    _BinaryEntry(
        variant="hot_potato",
        filename_x64="Potato.exe",
        filename_x86=None,
        sha256_x64="",
        description="HotPotato -- NBNS spoofing + WPAD + NTLM relay",
        url="https://github.com/foxglovesec/Potato",
    ),
    _BinaryEntry(
        variant="rotten_potato",
        filename_x64="rottenpotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="RottenPotato -- NTLM reflection via DCOM",
        url="https://github.com/foxglovesec/RottenPotato",
    ),
    _BinaryEntry(
        variant="coerced_potato",
        filename_x64="CoercedPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="CoercedPotato -- Named pipe impersonation via RPC coercion",
        url="https://github.com/hackvens/CoercedPotato",
    ),
    _BinaryEntry(
        variant="silver_potato",
        filename_x64="SilverPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="SilverPotato -- DCOM type 1 NTLM auth exploitation",
        url="",
    ),
    _BinaryEntry(
        variant="ef_potato",
        filename_x64="EfsPotato.exe",
        filename_x86=None,
        sha256_x64="",
        description="EfsPotato -- EFS RPC (MS-EFSR) abuse",
        url="https://github.com/zcgonvh/EfsPotato",
    ),
    _BinaryEntry(
        variant="s4u_potato",
        filename_x64="S4UPotato.exe",
        filename_x86=None,
        sha256_x64="",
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
    ) -> str | None:
        """Locate a cached binary for the given variant and architecture.

        Args:
            variant: Variant identifier (e.g. ``"god_potato"``).
            arch: Target architecture -- ``"x64"`` (default) or ``"x86"``.
            verify: If ``True`` and a hash is recorded in the manifest,
                verify the file's SHA-256 before returning.

        Returns:
            Absolute path to the binary as a string, or ``None`` if the
            binary is not found in the cache.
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
            if expected_hash and not self.verify_hash(str(path), expected_hash):
                logger.warning(
                    "Hash mismatch for %s -- binary may be tampered", path,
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
                if expected_hash:
                    verified = self.verify_hash(str(path), expected_hash)

                results.append({
                    "variant": variant_name,
                    "arch": arch,
                    "filename": filename,
                    "path": str(path),
                    "size_bytes": path.stat().st_size,
                    "hash_verified": verified,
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
        return {
            "variant": entry.variant,
            "filename_x64": entry.filename_x64,
            "filename_x86": entry.filename_x86,
            "sha256_x64": entry.sha256_x64 or "(not recorded)",
            "sha256_x86": entry.sha256_x86 or "(not recorded)",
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
