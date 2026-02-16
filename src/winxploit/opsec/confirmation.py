"""
winxploit.opsec.confirmation - OPSEC Confirmation Flow
=======================================================

Implements the operator-facing confirmation workflow that decides whether
a module execution should be:

* **Auto-approved** -- risk score is below the auto-approve threshold.
* **Confirmation required** -- risk score is between the auto-approve
  and blocking thresholds; the operator must acknowledge the risk.
* **Blocked** -- risk score exceeds the blocking threshold; execution
  is denied unless the operator explicitly overrides.

The thresholds are driven by the active :class:`~winxploit.opsec.profiles.base.OPSECProfile`.

Usage::

    from winxploit.opsec.confirmation import ConfirmationFlow

    flow = ConfirmationFlow(auto_approve_threshold=50, block_threshold=90)
    decision = await flow.evaluate(preflight_result)

    if decision.action == "approve":
        await module.run(session)
    elif decision.action == "confirm":
        if operator_says_yes(decision.message):
            await module.run(session)
    else:  # "block"
        print(decision.message)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from winxploit.opsec.engine import PreflightResult
    from winxploit.opsec.profiles.base import OPSECProfile

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class ConfirmationDecision:
    """The outcome of the confirmation flow evaluation.

    Attributes
    ----------
    action:
        One of ``"approve"``, ``"confirm"``, or ``"block"``.
    message:
        Human-readable message explaining the decision and risk summary.
    risk_summary:
        Short summary string of the risk assessment (e.g.
        ``"Risk: 42.5/100 [MEDIUM]"``).
    warnings:
        Forwarded warnings from the preflight result.
    recommendations:
        Forwarded recommendations from the preflight result.
    override_allowed:
        Whether the operator can override a ``"block"`` decision.
        Certain profiles may forbid overrides entirely.
    """

    action: str = "approve"
    message: str = ""
    risk_summary: str = ""
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    override_allowed: bool = True

    def __str__(self) -> str:
        return f"ConfirmationDecision(action={self.action}, {self.risk_summary})"


# ---------------------------------------------------------------------------
# ConfirmationFlow
# ---------------------------------------------------------------------------


class ConfirmationFlow:
    """Evaluates preflight results and determines operator-facing action.

    The flow applies configurable thresholds to the risk score from the
    :class:`~winxploit.opsec.engine.PreflightResult` and produces a
    :class:`ConfirmationDecision`.

    Parameters
    ----------
    auto_approve_threshold:
        Risk scores strictly below this value result in automatic
        approval (no operator prompt).  Range: 0--100.  Default: 50.
    block_threshold:
        Risk scores at or above this value result in a block.  Range:
        0--100.  Default: 90.
    allow_override:
        Whether blocked operations can be overridden by the operator.
        Default: ``True``.
    """

    def __init__(
        self,
        auto_approve_threshold: int = 50,
        block_threshold: int = 90,
        allow_override: bool = True,
    ) -> None:
        if auto_approve_threshold < 0 or auto_approve_threshold > 100:
            raise ValueError(
                f"auto_approve_threshold must be 0-100, got {auto_approve_threshold}"
            )
        if block_threshold < 0 or block_threshold > 100:
            raise ValueError(
                f"block_threshold must be 0-100, got {block_threshold}"
            )
        if block_threshold <= auto_approve_threshold:
            raise ValueError(
                f"block_threshold ({block_threshold}) must be greater than "
                f"auto_approve_threshold ({auto_approve_threshold})"
            )

        self._auto_approve_threshold = auto_approve_threshold
        self._block_threshold = block_threshold
        self._allow_override = allow_override

    # ------------------------------------------------------------------
    # Factory from profile
    # ------------------------------------------------------------------

    @classmethod
    def from_profile(cls, profile: OPSECProfile) -> ConfirmationFlow:
        """Create a :class:`ConfirmationFlow` initialised from an OPSEC profile.

        Parameters
        ----------
        profile:
            The OPSEC profile whose thresholds to use.

        Returns
        -------
        ConfirmationFlow
            A new flow instance configured to the profile's thresholds.
        """
        return cls(
            auto_approve_threshold=profile.auto_approve_threshold,
            block_threshold=profile.block_threshold,
        )

    # ------------------------------------------------------------------
    # Core evaluation
    # ------------------------------------------------------------------

    async def evaluate(self, preflight_result: PreflightResult) -> ConfirmationDecision:
        """Evaluate a preflight result and produce a confirmation decision.

        Parameters
        ----------
        preflight_result:
            The result of :meth:`~winxploit.opsec.engine.OPSECEngine.preflight_check`.

        Returns
        -------
        ConfirmationDecision
            The action the framework should take.
        """
        risk_score = preflight_result.risk_score
        risk_level = preflight_result.risk_level
        risk_summary = f"Risk: {risk_score:.1f}/100 [{risk_level.upper()}]"

        # If already blocked by the engine (profile constraints), forward.
        if not preflight_result.allowed:
            message = self.format_blocking_message(preflight_result)
            return ConfirmationDecision(
                action="block",
                message=message,
                risk_summary=risk_summary,
                warnings=list(preflight_result.warnings),
                recommendations=list(preflight_result.recommendations),
                override_allowed=self._allow_override,
            )

        # Threshold-based decision.
        if risk_score < self._auto_approve_threshold:
            message = self._format_approval_message(preflight_result)
            logger.info(
                "Auto-approved: risk %.1f < threshold %d",
                risk_score,
                self._auto_approve_threshold,
            )
            return ConfirmationDecision(
                action="approve",
                message=message,
                risk_summary=risk_summary,
                warnings=list(preflight_result.warnings),
                recommendations=list(preflight_result.recommendations),
            )

        if risk_score >= self._block_threshold:
            message = self.format_blocking_message(preflight_result)
            logger.warning(
                "Blocked: risk %.1f >= threshold %d",
                risk_score,
                self._block_threshold,
            )
            return ConfirmationDecision(
                action="block",
                message=message,
                risk_summary=risk_summary,
                warnings=list(preflight_result.warnings),
                recommendations=list(preflight_result.recommendations),
                override_allowed=self._allow_override,
            )

        # In between -- confirmation required.
        message = self.format_warning(preflight_result)
        logger.info(
            "Confirmation required: risk %.1f (auto=%d, block=%d)",
            risk_score,
            self._auto_approve_threshold,
            self._block_threshold,
        )
        return ConfirmationDecision(
            action="confirm",
            message=message,
            risk_summary=risk_summary,
            warnings=list(preflight_result.warnings),
            recommendations=list(preflight_result.recommendations),
        )

    # ------------------------------------------------------------------
    # Formatting methods
    # ------------------------------------------------------------------

    def format_warning(self, preflight_result: PreflightResult) -> str:
        """Format a risk warning message for operator confirmation.

        Parameters
        ----------
        preflight_result:
            The preflight result to format.

        Returns
        -------
        str
            Multi-line warning message.
        """
        lines: list[str] = []
        lines.append("=" * 60)
        lines.append("  OPSEC WARNING -- Operator Confirmation Required")
        lines.append("=" * 60)
        lines.append("")
        lines.append(
            f"  Risk Score: {preflight_result.risk_score:.1f}/100 "
            f"[{preflight_result.risk_level.upper()}]"
        )
        lines.append("")

        if preflight_result.defense_summary:
            lines.append("  Target Defense Posture:")
            ds = preflight_result.defense_summary
            if ds.get("has_edr"):
                lines.append("    EDR:    ACTIVE")
            if ds.get("has_av"):
                lines.append("    AV:     ACTIVE")
            if ds.get("has_sysmon"):
                lines.append("    Sysmon: ACTIVE")
            running = ds.get("running_products", [])
            if running:
                lines.append(f"    Products: {', '.join(running[:5])}")
                if len(running) > 5:
                    lines.append(f"              (+{len(running) - 5} more)")
            lines.append("")

        if preflight_result.warnings:
            lines.append("  Warnings:")
            for i, warning in enumerate(preflight_result.warnings, 1):
                lines.append(f"    {i}. {warning}")
            lines.append("")

        if preflight_result.recommendations:
            lines.append("  Recommendations:")
            for i, rec in enumerate(preflight_result.recommendations[:5], 1):
                lines.append(f"    {i}. {rec}")
            remaining = len(preflight_result.recommendations) - 5
            if remaining > 0:
                lines.append(f"    (+{remaining} more recommendations)")
            lines.append("")

        if (
            preflight_result.detection_risk
            and preflight_result.detection_risk.detections
        ):
            lines.append("  Detection Risk Details:")
            sorted_detections = sorted(
                preflight_result.detection_risk.detections,
                key=lambda d: d[2],
                reverse=True,
            )
            for defense, technique, prob in sorted_detections[:5]:
                bar_len = int(prob / 5)
                bar = "#" * bar_len + "-" * (20 - bar_len)
                lines.append(
                    f"    {technique:<12} vs {defense:<20} "
                    f"[{bar}] {prob:.0f}%"
                )
            remaining_det = len(sorted_detections) - 5
            if remaining_det > 0:
                lines.append(f"    (+{remaining_det} more detections)")
            lines.append("")

        lines.append("  Do you want to proceed? [y/N]")
        lines.append("=" * 60)

        return "\n".join(lines)

    def format_blocking_message(self, preflight_result: PreflightResult) -> str:
        """Format a blocking message when the operation is denied.

        Parameters
        ----------
        preflight_result:
            The preflight result to format.

        Returns
        -------
        str
            Multi-line blocking message.
        """
        lines: list[str] = []
        lines.append("!" * 60)
        lines.append("  OPSEC BLOCK -- Operation Denied")
        lines.append("!" * 60)
        lines.append("")
        lines.append(
            f"  Risk Score: {preflight_result.risk_score:.1f}/100 "
            f"[{preflight_result.risk_level.upper()}]"
        )
        lines.append("")

        if preflight_result.blocking_reason:
            lines.append(f"  Reason: {preflight_result.blocking_reason}")
            lines.append("")

        if preflight_result.warnings:
            lines.append("  Warnings:")
            for i, warning in enumerate(preflight_result.warnings, 1):
                lines.append(f"    {i}. {warning}")
            lines.append("")

        if preflight_result.recommendations:
            lines.append("  Suggested Actions:")
            for i, rec in enumerate(preflight_result.recommendations[:5], 1):
                lines.append(f"    {i}. {rec}")
            lines.append("")

        if self._allow_override:
            lines.append(
                "  Override: Use 'set FORCE_EXECUTE true' or pass "
                "--force to bypass this block."
            )
        else:
            lines.append(
                "  Override: NOT available. The current OPSEC profile "
                "does not permit overriding blocked operations."
            )

        lines.append("!" * 60)

        return "\n".join(lines)

    @staticmethod
    def _format_approval_message(preflight_result: PreflightResult) -> str:
        """Format a brief approval message.

        Parameters
        ----------
        preflight_result:
            The preflight result to format.

        Returns
        -------
        str
            Short approval message.
        """
        lines: list[str] = [
            f"OPSEC check passed. Risk: {preflight_result.risk_score:.1f}/100 "
            f"[{preflight_result.risk_level.upper()}]",
        ]

        if preflight_result.warnings:
            lines.append(f"  ({len(preflight_result.warnings)} warning(s) -- "
                         f"review with 'opsec details')")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def auto_approve_threshold(self) -> int:
        """Return the auto-approve threshold."""
        return self._auto_approve_threshold

    @property
    def block_threshold(self) -> int:
        """Return the block threshold."""
        return self._block_threshold

    @property
    def allow_override(self) -> bool:
        """Return whether overrides are permitted."""
        return self._allow_override

    def __repr__(self) -> str:
        return (
            f"<ConfirmationFlow auto_approve={self._auto_approve_threshold} "
            f"block={self._block_threshold} "
            f"override={'yes' if self._allow_override else 'no'}>"
        )
