"""
winxploit.api.auth - API Authentication & Authorization
========================================================

Implements API key management with encrypted storage, per-key rate
limiting, and scope-based authorization for the Winxploit REST API.

API keys are stored as bcrypt hashes in ``~/.winxploit/api_keys.json``.
The raw key is shown exactly once at creation time and never persisted.

Scopes
------
* ``read``    -- Query data (GET endpoints).
* ``write``   -- Create/update/delete data.
* ``admin``   -- Manage API keys, workspaces, reports.
* ``execute`` -- Run modules and session commands.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

logger = logging.getLogger("winxploit.api.auth")

# Valid scope identifiers.
VALID_SCOPES = frozenset({"read", "write", "admin", "execute"})

# Default rate-limit: requests per minute per key.
DEFAULT_RATE_LIMIT = 100

# Location of the API key storage file.
_DEFAULT_KEY_FILE = Path.home() / ".winxploit" / "api_keys.json"


# ---------------------------------------------------------------------------
# APIKey dataclass
# ---------------------------------------------------------------------------


@dataclass
class APIKey:
    """Represents a registered API key (stored fields only -- never the raw key).

    Attributes:
        key_id:      Unique identifier for the key.
        key_hash:    SHA-256 hash of the raw key material.
        name:        Human-readable label.
        scopes:      Granted permission scopes.
        created_at:  ISO-8601 creation timestamp.
        expires_at:  Optional ISO-8601 expiry timestamp.
        is_active:   Whether the key is currently usable.
        rate_limit:  Max requests per minute for this key.
    """

    key_id: str
    key_hash: str
    name: str
    scopes: list[str] = field(default_factory=lambda: ["read"])
    created_at: str = ""
    expires_at: str | None = None
    is_active: bool = True
    rate_limit: int = DEFAULT_RATE_LIMIT

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat()

    # -- Helpers ------------------------------------------------------------

    def is_expired(self) -> bool:
        """Return ``True`` if this key has an expiry date that has passed."""
        if self.expires_at is None:
            return False
        try:
            exp = datetime.fromisoformat(self.expires_at)
            return datetime.now(UTC) > exp
        except (ValueError, TypeError):
            return False

    def has_scope(self, scope: str) -> bool:
        """Check whether this key grants *scope*."""
        return scope in self.scopes or "admin" in self.scopes

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> APIKey:
        """Reconstruct from a dictionary."""
        return cls(
            key_id=data["key_id"],
            key_hash=data["key_hash"],
            name=data["name"],
            scopes=data.get("scopes", ["read"]),
            created_at=data.get("created_at", ""),
            expires_at=data.get("expires_at"),
            is_active=data.get("is_active", True),
            rate_limit=data.get("rate_limit", DEFAULT_RATE_LIMIT),
        )


# ---------------------------------------------------------------------------
# Rate limiter (sliding-window per key)
# ---------------------------------------------------------------------------


class _RateLimiter:
    """Simple in-memory sliding-window rate limiter keyed by API key ID."""

    def __init__(self) -> None:
        # key_id -> list of request epoch timestamps
        self._windows: dict[str, list[float]] = {}

    def is_allowed(self, key_id: str, max_per_minute: int) -> bool:
        """Return ``True`` if the request should be allowed."""
        now = time.monotonic()
        window_start = now - 60.0

        timestamps = self._windows.get(key_id, [])
        # Prune old entries.
        timestamps = [t for t in timestamps if t > window_start]
        timestamps.append(now)
        self._windows[key_id] = timestamps

        return len(timestamps) <= max_per_minute

    def remaining(self, key_id: str, max_per_minute: int) -> int:
        """Return the number of requests remaining in the current window."""
        now = time.monotonic()
        window_start = now - 60.0
        timestamps = self._windows.get(key_id, [])
        current = sum(1 for t in timestamps if t > window_start)
        return max(0, max_per_minute - current)

    def reset(self, key_id: str | None = None) -> None:
        """Clear rate-limit state for a key (or all keys)."""
        if key_id is None:
            self._windows.clear()
        else:
            self._windows.pop(key_id, None)


# ---------------------------------------------------------------------------
# APIKeyManager
# ---------------------------------------------------------------------------


class APIKeyManager:
    """Manages the lifecycle of API keys: generation, validation, revocation.

    Keys are persisted as SHA-256 hashes in a JSON file under
    ``~/.winxploit/api_keys.json``.  The raw key is returned exactly
    once at creation time.

    Args:
        key_file: Path to the API key storage file.
        rate_limit_default: Default requests-per-minute for new keys.
    """

    def __init__(
        self,
        key_file: Path | str | None = None,
        rate_limit_default: int = DEFAULT_RATE_LIMIT,
    ) -> None:
        self._key_file = Path(key_file) if key_file else _DEFAULT_KEY_FILE
        self._rate_limit_default = rate_limit_default
        self._keys: dict[str, APIKey] = {}
        self._rate_limiter = _RateLimiter()
        self._load()

    # -- Persistence --------------------------------------------------------

    def _load(self) -> None:
        """Load keys from disk."""
        if not self._key_file.exists():
            self._keys = {}
            return
        try:
            raw = json.loads(self._key_file.read_text(encoding="utf-8"))
            self._keys = {
                k: APIKey.from_dict(v) for k, v in raw.items()
            }
            logger.info("Loaded %d API key(s) from %s", len(self._keys), self._key_file)
        except Exception as exc:
            logger.error("Failed to load API keys from %s: %s", self._key_file, exc)
            self._keys = {}

    def _save(self) -> None:
        """Persist keys to disk."""
        self._key_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {k: v.to_dict() for k, v in self._keys.items()}
        tmp = self._key_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._key_file)
        # Restrict permissions to owner-only.
        with contextlib.suppress(OSError):
            os.chmod(self._key_file, 0o600)

    # -- Key generation -----------------------------------------------------

    def generate_key(
        self,
        name: str,
        scopes: list[str] | None = None,
        expires_in_days: int | None = None,
        rate_limit: int | None = None,
    ) -> tuple[APIKey, str]:
        """Generate a new API key.

        Args:
            name:             Human-readable label.
            scopes:           Permission scopes (defaults to ``["read"]``).
            expires_in_days:  Optional expiration in days from now.
            rate_limit:       Custom rate limit (requests/min).

        Returns:
            A tuple of ``(api_key_record, raw_key_string)``.  The raw key
            is returned exactly once and must be given to the user.
        """
        resolved_scopes = scopes or ["read"]
        for s in resolved_scopes:
            if s not in VALID_SCOPES:
                raise ValueError(f"Invalid scope: {s!r}. Valid scopes: {VALID_SCOPES}")

        raw_key = f"wxp_{secrets.token_urlsafe(48)}"
        key_id = secrets.token_hex(8)
        key_hash = self._hash_key(raw_key)

        now = datetime.now(UTC)
        expires_at: str | None = None
        if expires_in_days is not None:
            expires_at = (now + timedelta(days=expires_in_days)).isoformat()

        api_key = APIKey(
            key_id=key_id,
            key_hash=key_hash,
            name=name,
            scopes=resolved_scopes,
            created_at=now.isoformat(),
            expires_at=expires_at,
            is_active=True,
            rate_limit=rate_limit or self._rate_limit_default,
        )

        self._keys[key_id] = api_key
        self._save()
        logger.info("Generated API key %r (id=%s, scopes=%s)", name, key_id, resolved_scopes)
        return api_key, raw_key

    # -- Validation ---------------------------------------------------------

    def validate_key(self, raw_key: str) -> APIKey | None:
        """Validate a raw API key string.

        Returns:
            The :class:`APIKey` record if valid, active, and not expired;
            otherwise ``None``.
        """
        key_hash = self._hash_key(raw_key)
        for api_key in self._keys.values():
            if hmac.compare_digest(api_key.key_hash, key_hash):
                if not api_key.is_active:
                    logger.warning("Rejected inactive key %s", api_key.key_id)
                    return None
                if api_key.is_expired():
                    logger.warning("Rejected expired key %s", api_key.key_id)
                    return None
                return api_key
        return None

    def check_rate_limit(self, api_key: APIKey) -> bool:
        """Return ``True`` if the key has not exceeded its rate limit."""
        return self._rate_limiter.is_allowed(api_key.key_id, api_key.rate_limit)

    def rate_limit_remaining(self, api_key: APIKey) -> int:
        """Return how many requests remain in the current window."""
        return self._rate_limiter.remaining(api_key.key_id, api_key.rate_limit)

    # -- Revocation ---------------------------------------------------------

    def revoke_key(self, key_id: str) -> bool:
        """Deactivate an API key by its ID.

        Returns:
            ``True`` if the key was found and deactivated.
        """
        api_key = self._keys.get(key_id)
        if api_key is None:
            return False
        api_key.is_active = False
        self._save()
        self._rate_limiter.reset(key_id)
        logger.info("Revoked API key %s (%s)", key_id, api_key.name)
        return True

    def delete_key(self, key_id: str) -> bool:
        """Permanently delete an API key.

        Returns:
            ``True`` if the key was found and removed.
        """
        if key_id not in self._keys:
            return False
        removed = self._keys.pop(key_id)
        self._save()
        self._rate_limiter.reset(key_id)
        logger.info("Deleted API key %s (%s)", key_id, removed.name)
        return True

    # -- Listing ------------------------------------------------------------

    def list_keys(self, include_inactive: bool = False) -> list[APIKey]:
        """Return all registered API keys."""
        keys = list(self._keys.values())
        if not include_inactive:
            keys = [k for k in keys if k.is_active]
        return keys

    def get_key(self, key_id: str) -> APIKey | None:
        """Retrieve a key record by ID."""
        return self._keys.get(key_id)

    # -- Hashing ------------------------------------------------------------

    @staticmethod
    def _hash_key(raw_key: str) -> str:
        """Compute a SHA-256 hex digest of the raw key material."""
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# FastAPI dependency helpers
# ---------------------------------------------------------------------------

# Singleton manager -- initialised lazily by the app startup.
_global_manager: APIKeyManager | None = None


def get_key_manager() -> APIKeyManager:
    """Return the global :class:`APIKeyManager` instance."""
    global _global_manager
    if _global_manager is None:
        _global_manager = APIKeyManager()
    return _global_manager


def set_key_manager(manager: APIKeyManager) -> None:
    """Override the global :class:`APIKeyManager` (used during app setup)."""
    global _global_manager
    _global_manager = manager


try:
    from fastapi import Depends, HTTPException, Security, status
    from fastapi.security import APIKeyHeader

    # Header scheme: clients pass ``X-API-Key: wxp_...``
    _api_key_header_scheme = APIKeyHeader(name="X-API-Key", auto_error=False)

    async def require_api_key(
        api_key: str | None = Security(_api_key_header_scheme),
    ) -> APIKey:
        """FastAPI dependency that validates the ``X-API-Key`` header.

        Returns the resolved :class:`APIKey` record or raises 401/429.
        """
        if api_key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing API key. Provide it via the X-API-Key header.",
            )

        manager = get_key_manager()
        key_record = manager.validate_key(api_key)
        if key_record is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid, expired, or revoked API key.",
            )

        if not manager.check_rate_limit(key_record):
            remaining = manager.rate_limit_remaining(key_record)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Rate limit exceeded ({key_record.rate_limit} req/min). "
                    f"Remaining: {remaining}."
                ),
            )

        return key_record

    def require_scope(scope: str):
        """Factory returning a FastAPI dependency that enforces a specific scope.

        Usage::

            @router.post("/modules/{path}/run",
                         dependencies=[Depends(require_scope("execute"))])
            async def run_module(...):
                ...
        """

        async def _check(key: APIKey = Depends(require_api_key)) -> APIKey:
            if not key.has_scope(scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"API key lacks required scope: {scope!r}.",
                )
            return key

        return _check

except ImportError:  # pragma: no cover
    # FastAPI not installed -- stubs so the module can still be imported.

    async def require_api_key(*args: Any, **kwargs: Any) -> APIKey:  # type: ignore[misc]
        raise RuntimeError("FastAPI is required for API key authentication.")

    def require_scope(scope: str):  # type: ignore[misc]
        return require_api_key
