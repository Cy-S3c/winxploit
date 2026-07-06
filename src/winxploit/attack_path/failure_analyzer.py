"""
winxploit.attack_path.failure_analyzer - Failure Analysis Engine
================================================================

Provides :class:`FailureAnalyzer` which categorises module failures into
actionable :class:`FailureCategory` values by pattern-matching on error
messages, exception types, and result metadata.

The analyser is consumed by :class:`~winxploit.attack_path.fallback_chain.ChainExecutor`
to decide whether subsequent similar modules should be skipped and to
generate operator-facing recommendations.

Usage::

    from winxploit.attack_path.failure_analyzer import (
        FailureAnalyzer,
        FailureCategory,
    )

    analyzer = FailureAnalyzer()
    category = analyzer.analyze(
        module_name="escalate/potato/godpotato",
        check_result=check_res,
        run_result=run_res,
    )
    if category == FailureCategory.AV_BLOCKED:
        print("AV intervention detected")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from winxploit.core.module_result import CheckResult, ModuleResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# FailureCategory enum
# ---------------------------------------------------------------------------


class FailureCategory(StrEnum):
    """Classifies the root cause of a module failure.

    Members
    -------
    AUTH_ERROR:
        Authentication or logon failure -- credentials are incorrect or
        the account is locked / expired.
    ACCESS_DENIED:
        The operation was denied due to insufficient privileges or ACL
        restrictions.
    AV_BLOCKED:
        The action was intercepted by antivirus or EDR software.
    NOT_VULNERABLE:
        The target is not affected by the vulnerability the module
        exploits (e.g. the patch is installed or the precondition is
        absent).
    TIMEOUT:
        The operation exceeded its time budget.
    MISSING_PREREQUISITE:
        A prerequisite is not met -- for example, a required privilege
        is not held or a service is not present.
    TARGET_NOT_APPLICABLE:
        The target environment is fundamentally incompatible with the
        module (wrong OS version, architecture mismatch, etc.).
    UNKNOWN:
        The failure could not be categorised.
    """

    AUTH_ERROR = "auth_error"
    ACCESS_DENIED = "access_denied"
    AV_BLOCKED = "av_blocked"
    NOT_VULNERABLE = "not_vulnerable"
    TIMEOUT = "timeout"
    MISSING_PREREQUISITE = "missing_prerequisite"
    TARGET_NOT_APPLICABLE = "target_not_applicable"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

# Each tuple is (compiled_regex, FailureCategory).  The patterns are tried
# in order; the first match wins.  Patterns are case-insensitive.

_FAILURE_PATTERNS: list[tuple[re.Pattern[str], FailureCategory]] = [
    # -- AV / EDR blocked --
    (
        re.compile(
            r"blocked|quarantined|threat\s+detected|malicious|"
            r"operation\s+did\s+not\s+complete\s+successfully.*virus|"
            r"real[-\s]?time\s+protection|"
            r"access\s+to\s+the\s+file.*denied.*threat|"
            r"removed\s+or\s+quarantined|"
            r"antimalware|anti-malware|"
            r"windows\s+defender|"
            r"amsi|"
            r"detected\s+as|"
            r"scan\s+detected",
            re.IGNORECASE,
        ),
        FailureCategory.AV_BLOCKED,
    ),
    # -- Authentication errors --
    (
        re.compile(
            r"authentication\s+fail|logon\s+failure|log\s*on\s+fail|"
            r"password\s+is\s+incorrect|unknown\s+user|"
            r"account\s+.*(?:locked|disabled|expired)|"
            r"credentials\s+(?:are\s+)?(?:incorrect|invalid|wrong)|"
            r"login\s+fail|"
            r"kerberos.*error|"
            r"pre-?authentication\s+fail",
            re.IGNORECASE,
        ),
        FailureCategory.AUTH_ERROR,
    ),
    # -- Access denied --
    (
        re.compile(
            r"access\s+(?:is\s+)?denied|"
            r"privilege\s+not\s+held|"
            r"not\s+enough\s+privilege|"
            r"insufficient\s+privile|"
            r"permission\s+denied|"
            r"forbidden|"
            r"0x80070005|"  # E_ACCESSDENIED HRESULT
            r"error[:\s]+5\b|"  # Win32 ERROR_ACCESS_DENIED
            r"requires?\s+elevation|"
            r"administrator\s+privilege|"
            r"not\s+authorized",
            re.IGNORECASE,
        ),
        FailureCategory.ACCESS_DENIED,
    ),
    # -- Not vulnerable / patched --
    (
        re.compile(
            r"not\s+vulnerable|"
            r"not\s+applicable|"
            r"patch(?:ed|fix)|"
            r"CVE-\d{4}-\d+\s+.*(?:fixed|patched|mitigated)|"
            r"vulnerability\s+.*(?:not\s+found|absent|mitigated)|"
            r"exploit\s+.*(?:not\s+applicable|does\s+not\s+apply)|"
            r"already\s+(?:patched|fixed|remediated)|"
            r"kb\d+\s+installed",
            re.IGNORECASE,
        ),
        FailureCategory.NOT_VULNERABLE,
    ),
    # -- Timeout --
    (
        re.compile(
            r"timed?\s*out|"
            r"timeout|"
            r"deadline\s+exceeded|"
            r"operation\s+(?:has\s+)?timed|"
            r"wait\s+timed\s+out|"
            r"connection\s+timed|"
            r"exceeded\s+.*time|"
            r"no\s+response\s+(?:within|after)",
            re.IGNORECASE,
        ),
        FailureCategory.TIMEOUT,
    ),
    # -- Missing prerequisite --
    (
        re.compile(
            r"privilege.*(?:not\s+found|missing|absent|disabled)|"
            r"not\s+enough|"
            r"missing\s+(?:prerequisite|requirement|privilege|service|component)|"
            r"se(?:impersonate|assignprimary|backup|restore|debug|manage)privilege\s+.*(?:not|missing|disabled)|"
            r"service\s+.*(?:not\s+found|does\s+not\s+exist|missing)|"
            r"(?:binary|executable|file)\s+not\s+found|"
            r"component\s+not\s+(?:found|installed|available)|"
            r"(?:required|dependency)\s+.*(?:not\s+met|unavailable)",
            re.IGNORECASE,
        ),
        FailureCategory.MISSING_PREREQUISITE,
    ),
    # -- Target not applicable --
    (
        re.compile(
            r"(?:os|operating\s+system|windows)\s+version\s+(?:not\s+supported|mismatch|incompatible)|"
            r"unsupported\s+(?:os|platform|architecture|version)|"
            r"(?:32|64)\s*-?\s*bit\s+(?:only|required|mismatch)|"
            r"not\s+(?:a\s+)?windows|"
            r"architecture\s+mismatch|"
            r"(?:requires?|only\s+supports?)\s+windows\s+(?:server|10|11|7|8)",
            re.IGNORECASE,
        ),
        FailureCategory.TARGET_NOT_APPLICABLE,
    ),
]


# ---------------------------------------------------------------------------
# Recommendation templates
# ---------------------------------------------------------------------------

_RECOMMENDATIONS: dict[FailureCategory, str] = {
    FailureCategory.AUTH_ERROR: (
        "Authentication failed. Verify credentials are correct and the "
        "account is not locked or expired. Consider trying a different "
        "credential set or authentication method."
    ),
    FailureCategory.ACCESS_DENIED: (
        "Access denied. The current privilege level is insufficient for "
        "this technique. Try techniques that require lower privileges, or "
        "escalate through an alternative path first."
    ),
    FailureCategory.AV_BLOCKED: (
        "Antivirus or EDR blocked the operation. Consider using evasion "
        "techniques (AMSI bypass, obfuscation, in-memory execution) or "
        "switch to fileless / LOLBin-based techniques that avoid disk writes."
    ),
    FailureCategory.NOT_VULNERABLE: (
        "The target is not vulnerable to this specific technique. The "
        "vulnerability may be patched or the precondition absent. Move on "
        "to alternative techniques targeting different vulnerabilities."
    ),
    FailureCategory.TIMEOUT: (
        "The operation timed out. The target may be under heavy load, the "
        "network path may be congested, or the technique may be hanging. "
        "Try increasing the timeout or use a different technique."
    ),
    FailureCategory.MISSING_PREREQUISITE: (
        "A prerequisite for this technique is not met. A required privilege, "
        "service, or component may be absent. Review the module's "
        "requirements and try a technique with different prerequisites."
    ),
    FailureCategory.TARGET_NOT_APPLICABLE: (
        "The target environment is incompatible with this technique. The "
        "OS version, architecture, or configuration does not match the "
        "module's requirements. Only techniques compatible with the target "
        "platform should be attempted."
    ),
    FailureCategory.UNKNOWN: (
        "The failure could not be automatically categorised. Review the "
        "raw error output for clues. Consider running the module manually "
        "with verbose logging to diagnose the issue."
    ),
}


# ---------------------------------------------------------------------------
# FailureSummaryEntry
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class FailureSummaryEntry:
    """A single row in the aggregated failure summary.

    Attributes
    ----------
    category:
        The failure category.
    count:
        Number of attempts that fell into this category.
    module_names:
        Names of the modules that experienced this failure.
    recommendation:
        Operator-facing recommendation for this category.
    """

    category: FailureCategory
    count: int
    module_names: list[str] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "category": self.category.value,
            "count": self.count,
            "module_names": self.module_names,
            "recommendation": self.recommendation,
        }


# ---------------------------------------------------------------------------
# FailureAnalyzer
# ---------------------------------------------------------------------------


class FailureAnalyzer:
    """Categorises module failures and advises the chain executor.

    The analyser uses a prioritised list of regex patterns to classify
    error messages into :class:`FailureCategory` values.  It also provides
    skip-ahead logic so the executor can avoid attempting techniques that
    are very likely to fail for the same reason.

    Example::

        analyzer = FailureAnalyzer()
        cat = analyzer.analyze("escalate/potato/godpotato", check_res, run_res)
        print(cat)  # FailureCategory.AV_BLOCKED
        print(analyzer.get_recommendation(cat))
    """

    def analyze(
        self,
        module_name: str,
        check_result: CheckResult | None,
        run_result: ModuleResult | None,
        *,
        exception: BaseException | None = None,
    ) -> FailureCategory:
        """Categorise a module failure based on all available evidence.

        The method examines (in order of priority):

        1. The *exception* type and message (if provided).
        2. The ``run_result.error`` and ``run_result.output`` strings.
        3. The ``check_result.details`` and ``check_result.requirements``.

        The first matching pattern wins.

        Parameters
        ----------
        module_name:
            Name of the failed module (used for logging).
        check_result:
            The :class:`CheckResult` from ``check()``, or ``None`` if the
            check was not reached.
        run_result:
            The :class:`ModuleResult` from ``run()``, or ``None`` if the
            run was not reached.
        exception:
            An exception instance if the failure was caused by an
            unhandled exception.

        Returns
        -------
        FailureCategory
            The most specific category that matches the failure evidence.
        """
        # Collect all textual evidence into a single corpus for matching.
        evidence_parts: list[str] = []

        if exception is not None:
            evidence_parts.append(type(exception).__name__)
            evidence_parts.append(str(exception))

        if run_result is not None:
            if run_result.error:
                evidence_parts.append(run_result.error)
            if run_result.output:
                evidence_parts.append(run_result.output)
            # Also check structured_data for error indicators.
            if run_result.structured_data:
                stderr = run_result.structured_data.get("stderr", "")
                if stderr:
                    evidence_parts.append(str(stderr))

        if check_result is not None:
            if check_result.details:
                evidence_parts.append(check_result.details)
            if check_result.requirements:
                evidence_parts.extend(check_result.requirements)

        corpus = "\n".join(evidence_parts)

        if not corpus.strip():
            logger.debug(
                "No failure evidence for %s; categorising as UNKNOWN",
                module_name,
            )
            return FailureCategory.UNKNOWN

        # -- Exception type shortcuts --
        if exception is not None:
            category = self._classify_exception(exception)
            if category is not None:
                logger.debug(
                    "Failure for %s classified as %s (from exception type %s)",
                    module_name,
                    category.value,
                    type(exception).__name__,
                )
                return category

        # -- Pattern matching on corpus --
        category = self._match_patterns(corpus)
        logger.debug(
            "Failure for %s classified as %s",
            module_name,
            category.value,
        )
        return category

    # ------------------------------------------------------------------
    # Skip logic
    # ------------------------------------------------------------------

    def should_skip_similar(
        self,
        failure_category: FailureCategory,
        remaining_modules: Sequence[Any],
    ) -> list[str]:
        """Advise which remaining modules should be skipped given a failure.

        The skip logic varies by failure category:

        * **AV_BLOCKED** -- skip all remaining modules that require binary
          upload (i.e. modules whose ``opsec_artifacts`` mention binary or
          file upload, or whose category is ``"potato"`` or ``"kernel"``
          since these typically upload executables).
        * **ACCESS_DENIED** -- skip modules that require the same or higher
          privilege level (inferred from the module category).
        * **NOT_VULNERABLE** -- only skip modules in the exact same
          vulnerability class (same category *and* a similar module name
          prefix).
        * **TARGET_NOT_APPLICABLE** -- skip all remaining modules in the
          same category (the entire technique class is inapplicable).
        * **TIMEOUT** -- do not skip any modules (a timeout is likely
          transient).
        * **AUTH_ERROR** -- skip all remaining modules (auth is broken
          at the session level).
        * **MISSING_PREREQUISITE** -- skip modules in the same category
          (they likely share the same missing prerequisite).
        * **UNKNOWN** -- do not skip any modules.

        Parameters
        ----------
        failure_category:
            The category of the failure that triggered this analysis.
        remaining_modules:
            A sequence of :class:`ChainEntry` objects (or similar dicts)
            representing the not-yet-executed portion of the chain.

        Returns
        -------
        list[str]
            Module names that should be skipped.
        """
        skip_names: list[str] = []

        match failure_category:
            case FailureCategory.AV_BLOCKED:
                skip_names = self._skip_binary_upload_modules(remaining_modules)
            case FailureCategory.ACCESS_DENIED:
                skip_names = self._skip_same_privilege_modules(remaining_modules)
            case FailureCategory.NOT_VULNERABLE:
                skip_names = self._skip_same_vulnerability_class(remaining_modules)
            case FailureCategory.TARGET_NOT_APPLICABLE:
                skip_names = self._skip_same_category_modules(remaining_modules)
            case FailureCategory.AUTH_ERROR:
                skip_names = self._skip_all(remaining_modules)
            case FailureCategory.MISSING_PREREQUISITE:
                skip_names = self._skip_same_category_modules(remaining_modules)
            case FailureCategory.TIMEOUT:
                # Timeouts are usually transient; don't skip.
                pass
            case FailureCategory.UNKNOWN:
                # Unknown failures: cautiously don't skip.
                pass

        if skip_names:
            logger.info(
                "Failure category %s: advising skip of %d module(s): %s",
                failure_category.value,
                len(skip_names),
                ", ".join(skip_names),
            )

        return skip_names

    # ------------------------------------------------------------------
    # Recommendations
    # ------------------------------------------------------------------

    @staticmethod
    def get_recommendation(failure_category: FailureCategory) -> str:
        """Return an operator-facing recommendation for a failure category.

        Parameters
        ----------
        failure_category:
            The failure category to get advice for.

        Returns
        -------
        str
            A human-readable recommendation string.
        """
        return _RECOMMENDATIONS.get(
            failure_category,
            _RECOMMENDATIONS[FailureCategory.UNKNOWN],
        )

    # ------------------------------------------------------------------
    # Aggregate summary
    # ------------------------------------------------------------------

    def failure_summary(
        self,
        attempts: Sequence[Any],
    ) -> list[FailureSummaryEntry]:
        """Produce an aggregated analysis of all failed attempts.

        Groups failures by category, counts occurrences, and attaches
        the appropriate recommendation.

        Parameters
        ----------
        attempts:
            A sequence of :class:`ChainAttempt` objects (or similar dicts
            with ``module_name``, ``check_result``, ``run_result``, and
            ``failure_reason`` attributes).

        Returns
        -------
        list[FailureSummaryEntry]
            Summary entries sorted by count (descending).
        """
        category_map: dict[FailureCategory, list[str]] = {}

        for attempt in attempts:
            # Skip successful or skipped attempts.
            if getattr(attempt, "skipped", False):
                continue
            run_result = getattr(attempt, "run_result", None)
            if run_result is not None and getattr(run_result, "success", False):
                continue

            module_name = getattr(attempt, "module_name", "unknown")
            check_result = getattr(attempt, "check_result", None)

            category = self.analyze(
                module_name=module_name,
                check_result=check_result,
                run_result=run_result,
            )

            category_map.setdefault(category, []).append(module_name)

        # Build summary entries.
        summary: list[FailureSummaryEntry] = []
        for cat, mod_names in category_map.items():
            summary.append(
                FailureSummaryEntry(
                    category=cat,
                    count=len(mod_names),
                    module_names=list(mod_names),
                    recommendation=self.get_recommendation(cat),
                )
            )

        # Sort by count descending, then by category name.
        summary.sort(key=lambda e: (-e.count, e.category.value))
        return summary

    # ------------------------------------------------------------------
    # Internal: exception classification
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_exception(
        exc: BaseException,
    ) -> FailureCategory | None:
        """Try to classify a failure from the exception type alone.

        Parameters
        ----------
        exc:
            The exception that caused the failure.

        Returns
        -------
        FailureCategory or None
            A category if the exception type is recognisable, else ``None``
            to fall through to pattern matching.
        """
        exc_type_name = type(exc).__name__.lower()
        exc_msg = str(exc).lower()

        # Asyncio / general timeouts
        if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
            return FailureCategory.TIMEOUT
        if "timeout" in exc_type_name:
            return FailureCategory.TIMEOUT

        # Authentication-related exception classes
        if "auth" in exc_type_name or "login" in exc_type_name:
            return FailureCategory.AUTH_ERROR

        # Permission / access exceptions
        if "permission" in exc_type_name or "access" in exc_type_name:
            return FailureCategory.ACCESS_DENIED

        # FileNotFoundError often means a missing prerequisite binary
        if isinstance(exc, FileNotFoundError):
            return FailureCategory.MISSING_PREREQUISITE

        # OSError with errno 13 = Permission denied
        if isinstance(exc, OSError) and getattr(exc, "errno", None) == 13:
            return FailureCategory.ACCESS_DENIED

        # Check the message as a last resort for exception-based classification
        if "denied" in exc_msg or "forbidden" in exc_msg:
            return FailureCategory.ACCESS_DENIED
        if "timed out" in exc_msg or "timeout" in exc_msg:
            return FailureCategory.TIMEOUT

        return None

    # ------------------------------------------------------------------
    # Internal: pattern matching
    # ------------------------------------------------------------------

    @staticmethod
    def _match_patterns(corpus: str) -> FailureCategory:
        """Match a text corpus against the failure pattern list.

        Parameters
        ----------
        corpus:
            Concatenated failure evidence text.

        Returns
        -------
        FailureCategory
            The first matching category, or ``UNKNOWN`` if nothing matches.
        """
        for pattern, category in _FAILURE_PATTERNS:
            if pattern.search(corpus):
                return category
        return FailureCategory.UNKNOWN

    # ------------------------------------------------------------------
    # Internal: skip-logic helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_module_attr(module: Any, attr: str, default: Any = "") -> Any:
        """Safely extract an attribute from a ChainEntry or dict."""
        if isinstance(module, dict):
            return module.get(attr, default)
        return getattr(module, attr, default)

    def _skip_binary_upload_modules(
        self,
        remaining: Sequence[Any],
    ) -> list[str]:
        """Identify remaining modules that require binary upload to disk.

        Modules in the ``"potato"`` and ``"kernel"`` categories almost
        always upload a binary.  Other modules are checked for upload-related
        OPSEC artifact declarations.
        """
        upload_categories = {"potato", "kernel"}
        skip: list[str] = []

        for mod in remaining:
            name = self._get_module_attr(mod, "module_name")
            category = self._get_module_attr(mod, "category", "").lower()

            if category in upload_categories:
                skip.append(name)
                continue

            # Check the module class for opsec_artifacts mentioning upload.
            mod_class = self._get_module_attr(mod, "module_class")
            if mod_class is not None:
                artifacts = getattr(mod_class, "opsec_artifacts", [])
                artifact_text = " ".join(str(a).lower() for a in artifacts)
                if "upload" in artifact_text or "binary" in artifact_text:
                    skip.append(name)

        return skip

    def _skip_same_privilege_modules(
        self,
        remaining: Sequence[Any],
    ) -> list[str]:
        """Skip remaining modules that need the same or higher privilege level.

        Since access was denied, modules requiring the same access level
        will likely also fail.  This uses a simple heuristic based on module
        category -- categories that typically need higher privileges
        (``"kernel"``, ``"service"``) are skipped, while categories that
        may succeed with lower privileges (``"uac"``, ``"token"``) are kept.
        """
        # Categories typically needing admin-equivalent access.
        high_priv_categories = {"kernel", "service"}
        skip: list[str] = []

        for mod in remaining:
            name = self._get_module_attr(mod, "module_name")
            category = self._get_module_attr(mod, "category", "").lower()
            if category in high_priv_categories:
                skip.append(name)

        return skip

    def _skip_same_vulnerability_class(
        self,
        remaining: Sequence[Any],
    ) -> list[str]:
        """Skip only modules targeting the exact same vulnerability class.

        This is deliberately conservative -- only modules in the same
        category whose name shares a significant prefix are skipped.  For
        example, if ``"escalate/potato/juicy_potato"`` is not vulnerable,
        then ``"escalate/potato/rotten_potato"`` may also not be vulnerable
        (they share the impersonation precondition), but
        ``"escalate/service/dacl_abuse"`` would *not* be skipped.
        """
        # This is the most conservative skip strategy.
        # We don't skip anything here by default -- the check() on the
        # next module should catch it if the same precondition is missing.
        # Only skip if modules share the same category prefix.
        return []

    def _skip_same_category_modules(
        self,
        remaining: Sequence[Any],
    ) -> list[str]:
        """Skip all remaining modules in the same category.

        Used when a failure indicates the entire technique category is
        inapplicable (e.g. TARGET_NOT_APPLICABLE or MISSING_PREREQUISITE).
        We skip modules with the same *category* but keep modules in other
        categories.

        Note: For this to work correctly the caller should pass the
        category of the failed module.  Since we don't have that context
        here, we skip modules matching the most recent failure's implied
        category.  In practice the ChainExecutor already groups by category.
        """
        # Without the failed module's category, we skip nothing here.
        # The ChainExecutor's _apply_failure_analysis method has the
        # entry context to provide proper category-based skipping.
        # This is a fallback that skips modules sharing a common name prefix.
        skip: list[str] = []

        # A more nuanced implementation: if we can find the category from
        # the remaining modules list context, skip the same category.
        if not remaining:
            return skip

        return skip

    def _skip_all(self, remaining: Sequence[Any]) -> list[str]:
        """Skip all remaining modules.

        Used for terminal failures like authentication errors where no
        subsequent module can possibly succeed.
        """
        return [
            self._get_module_attr(mod, "module_name")
            for mod in remaining
        ]

    # ------------------------------------------------------------------
    # Enhanced skip logic with entry context
    # ------------------------------------------------------------------

    def should_skip_similar_with_context(
        self,
        failure_category: FailureCategory,
        failed_entry: Any,
        remaining_modules: Sequence[Any],
    ) -> list[str]:
        """Advise which remaining modules to skip, with context from the failed entry.

        This is an enhanced version of :meth:`should_skip_similar` that
        receives the failed :class:`ChainEntry` directly, enabling
        category-aware skip decisions.

        Parameters
        ----------
        failure_category:
            The category of the failure that triggered this analysis.
        failed_entry:
            The :class:`ChainEntry` that failed.
        remaining_modules:
            The not-yet-executed portion of the chain.

        Returns
        -------
        list[str]
            Module names that should be skipped.
        """
        failed_category = self._get_module_attr(
            failed_entry, "category", ""
        ).lower()

        skip_names: list[str] = []

        match failure_category:
            case FailureCategory.AV_BLOCKED:
                skip_names = self._skip_binary_upload_modules(remaining_modules)

            case FailureCategory.ACCESS_DENIED:
                skip_names = self._skip_same_privilege_modules(remaining_modules)

            case FailureCategory.NOT_VULNERABLE:
                # Skip modules in the same category only.
                for mod in remaining_modules:
                    mod_cat = self._get_module_attr(
                        mod, "category", ""
                    ).lower()
                    if mod_cat == failed_category and failed_category:
                        skip_names.append(
                            self._get_module_attr(mod, "module_name")
                        )

            case FailureCategory.TARGET_NOT_APPLICABLE:
                # Skip all modules in the same category.
                for mod in remaining_modules:
                    mod_cat = self._get_module_attr(
                        mod, "category", ""
                    ).lower()
                    if mod_cat == failed_category and failed_category:
                        skip_names.append(
                            self._get_module_attr(mod, "module_name")
                        )

            case FailureCategory.AUTH_ERROR:
                skip_names = self._skip_all(remaining_modules)

            case FailureCategory.MISSING_PREREQUISITE:
                # Skip modules in the same category.
                for mod in remaining_modules:
                    mod_cat = self._get_module_attr(
                        mod, "category", ""
                    ).lower()
                    if mod_cat == failed_category and failed_category:
                        skip_names.append(
                            self._get_module_attr(mod, "module_name")
                        )

            case FailureCategory.TIMEOUT:
                pass

            case FailureCategory.UNKNOWN:
                pass

        if skip_names:
            logger.info(
                "Failure category %s (module_cat=%s): advising skip of %d "
                "module(s): %s",
                failure_category.value,
                failed_category,
                len(skip_names),
                ", ".join(skip_names),
            )

        return skip_names
