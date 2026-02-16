"""
winxploit.opsec.engine - OPSEC Engine
======================================

The OPSEC Engine provides pre-flight risk assessment for Winxploit modules
before they are executed against a target.  It cross-references a module's
MITRE ATT&CK techniques, OPSEC rating, and artifact profile against the
active security posture detected on the target to produce a risk score and
actionable recommendations.

The engine is the central decision point for the operational-security
pipeline:

1. The operator selects a module.
2. The engine runs a **preflight check** against the current OPSEC profile
   and (optionally) the target's security posture.
3. The result is passed to the :class:`~winxploit.opsec.confirmation.ConfirmationFlow`
   to determine whether to auto-approve, prompt, or block the operation.

Usage::

    from winxploit.opsec.engine import OPSECEngine
    from winxploit.opsec.profiles.base import PROFILES

    engine = OPSECEngine(profile=PROFILES["PROFESSIONAL"])
    result = await engine.preflight_check(module, session=session)

    if result.allowed:
        await module.run(session)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from winxploit.core.module_base import OpsecRating

if TYPE_CHECKING:
    from winxploit.opsec.profiles.base import OPSECProfile
    from winxploit.opsec.security_detector import SecurityDetector, SecurityPosture

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Ordered OPSEC levels for comparison
# ---------------------------------------------------------------------------

_OPSEC_LEVEL_ORDER: dict[str, int] = {
    OpsecRating.STEALTH: 0,
    OpsecRating.LOW: 1,
    OpsecRating.MEDIUM: 2,
    OpsecRating.HIGH: 3,
    OpsecRating.LOUD: 4,
}


def _opsec_level_value(rating: str) -> int:
    """Return the numeric order of an OPSEC rating for comparison."""
    return _OPSEC_LEVEL_ORDER.get(rating, 2)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class DetectionRisk:
    """Result of scoring a module against the active defense posture.

    Attributes
    ----------
    score:
        Aggregate detection-risk score between 0.0 and 100.0.
    level:
        Human-readable risk level: ``"low"``, ``"medium"``, ``"high"``,
        or ``"critical"``.
    detections:
        List of ``(defense_name, technique_id, probability)`` tuples
        describing which defenses are likely to detect which techniques.
    mitigations:
        Suggested mitigations that could lower the detection risk.
    """

    score: float = 0.0
    level: str = "low"
    detections: list[tuple[str, str, float]] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return (
            f"DetectionRisk(score={self.score:.1f}, level={self.level}, "
            f"detections={len(self.detections)})"
        )


@dataclass
class PreflightResult:
    """Outcome of a preflight OPSEC check for a module.

    Attributes
    ----------
    allowed:
        Whether the module is permitted to run under the current profile
        and risk assessment.
    risk_score:
        Aggregate risk score between 0.0 and 100.0.
    risk_level:
        Human-readable level: ``"low"``, ``"medium"``, ``"high"``, or
        ``"critical"``.
    warnings:
        Informational warnings for the operator.
    recommendations:
        Actionable recommendations to reduce detection risk.
    blocking_reason:
        If ``allowed`` is ``False``, the reason why the operation was
        blocked.  ``None`` when the operation is allowed.
    defense_summary:
        Dictionary summarising the detected defense posture (e.g.
        ``{"edr": True, "sysmon": True, "av": "Windows Defender"}``).
    detection_risk:
        Detailed detection-risk breakdown (``None`` when no session
        was provided).
    """

    allowed: bool = True
    risk_score: float = 0.0
    risk_level: str = "low"
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    blocking_reason: str | None = None
    defense_summary: dict[str, Any] = field(default_factory=dict)
    detection_risk: DetectionRisk | None = None

    def __str__(self) -> str:
        status = "ALLOWED" if self.allowed else "BLOCKED"
        return (
            f"PreflightResult({status}, risk={self.risk_score:.1f} "
            f"[{self.risk_level}], warnings={len(self.warnings)}, "
            f"recommendations={len(self.recommendations)})"
        )


# ---------------------------------------------------------------------------
# DetectionRiskScorer
# ---------------------------------------------------------------------------

# Maps (technique_id, defense_keyword) -> base detection probability (0-100).
# The defense_keyword is matched case-insensitively against product names.
_TECHNIQUE_DEFENSE_MAP: dict[tuple[str, str], float] = {
    # T1003.001 - OS Credential Dumping: LSASS Memory
    ("T1003.001", "crowdstrike"): 95.0,
    ("T1003.001", "sentinelone"): 90.0,
    ("T1003.001", "carbon black"): 85.0,
    ("T1003.001", "cortex"): 90.0,
    ("T1003.001", "elastic"): 80.0,
    ("T1003.001", "windows defender"): 80.0,
    ("T1003.001", "defender"): 80.0,
    ("T1003.001", "sysmon"): 75.0,
    ("T1003.001", "kaspersky"): 70.0,
    ("T1003.001", "sophos"): 65.0,

    # T1059.001 - PowerShell
    ("T1059.001", "crowdstrike"): 85.0,
    ("T1059.001", "sentinelone"): 80.0,
    ("T1059.001", "carbon black"): 75.0,
    ("T1059.001", "cortex"): 80.0,
    ("T1059.001", "windows defender"): 70.0,
    ("T1059.001", "defender"): 70.0,
    ("T1059.001", "sysmon"): 60.0,
    ("T1059.001", "elastic"): 70.0,

    # T1059.003 - Windows Command Shell
    ("T1059.003", "crowdstrike"): 60.0,
    ("T1059.003", "sentinelone"): 55.0,
    ("T1059.003", "sysmon"): 50.0,
    ("T1059.003", "cortex"): 55.0,
    ("T1059.003", "windows defender"): 30.0,

    # T1218.011 - Rundll32 (Signed Binary Proxy Execution)
    ("T1218.011", "crowdstrike"): 75.0,
    ("T1218.011", "sentinelone"): 70.0,
    ("T1218.011", "sysmon"): 70.0,
    ("T1218.011", "cortex"): 65.0,
    ("T1218.011", "carbon black"): 60.0,
    ("T1218.011", "elastic"): 65.0,
    ("T1218.011", "windows defender"): 40.0,

    # T1218.010 - Regsvr32
    ("T1218.010", "crowdstrike"): 80.0,
    ("T1218.010", "sentinelone"): 75.0,
    ("T1218.010", "sysmon"): 65.0,
    ("T1218.010", "windows defender"): 50.0,

    # T1055 - Process Injection
    ("T1055", "crowdstrike"): 90.0,
    ("T1055", "sentinelone"): 85.0,
    ("T1055", "cortex"): 85.0,
    ("T1055", "carbon black"): 80.0,
    ("T1055", "elastic"): 75.0,
    ("T1055", "sysmon"): 70.0,
    ("T1055", "windows defender"): 50.0,

    # T1055.001 - DLL Injection
    ("T1055.001", "crowdstrike"): 88.0,
    ("T1055.001", "sentinelone"): 83.0,
    ("T1055.001", "cortex"): 82.0,
    ("T1055.001", "sysmon"): 65.0,
    ("T1055.001", "windows defender"): 45.0,

    # T1055.012 - Process Hollowing
    ("T1055.012", "crowdstrike"): 92.0,
    ("T1055.012", "sentinelone"): 88.0,
    ("T1055.012", "cortex"): 86.0,
    ("T1055.012", "elastic"): 78.0,
    ("T1055.012", "sysmon"): 60.0,
    ("T1055.012", "windows defender"): 55.0,

    # T1134 - Access Token Manipulation
    ("T1134", "crowdstrike"): 70.0,
    ("T1134", "sentinelone"): 65.0,
    ("T1134", "cortex"): 65.0,
    ("T1134", "sysmon"): 40.0,
    ("T1134", "windows defender"): 25.0,

    # T1543.003 - Windows Service
    ("T1543.003", "crowdstrike"): 75.0,
    ("T1543.003", "sentinelone"): 70.0,
    ("T1543.003", "sysmon"): 60.0,
    ("T1543.003", "cortex"): 65.0,
    ("T1543.003", "windows defender"): 45.0,

    # T1547.001 - Registry Run Keys / Startup Folder
    ("T1547.001", "crowdstrike"): 65.0,
    ("T1547.001", "sentinelone"): 60.0,
    ("T1547.001", "sysmon"): 70.0,
    ("T1547.001", "cortex"): 60.0,
    ("T1547.001", "windows defender"): 40.0,

    # T1053.005 - Scheduled Task
    ("T1053.005", "crowdstrike"): 70.0,
    ("T1053.005", "sentinelone"): 65.0,
    ("T1053.005", "sysmon"): 65.0,
    ("T1053.005", "cortex"): 60.0,
    ("T1053.005", "windows defender"): 35.0,

    # T1021.002 - SMB/Windows Admin Shares
    ("T1021.002", "crowdstrike"): 60.0,
    ("T1021.002", "sentinelone"): 55.0,
    ("T1021.002", "sysmon"): 45.0,
    ("T1021.002", "cortex"): 50.0,
    ("T1021.002", "windows defender"): 20.0,

    # T1021.006 - Windows Remote Management (WinRM)
    ("T1021.006", "crowdstrike"): 50.0,
    ("T1021.006", "sentinelone"): 45.0,
    ("T1021.006", "sysmon"): 40.0,
    ("T1021.006", "cortex"): 45.0,
    ("T1021.006", "windows defender"): 15.0,

    # T1569.002 - Service Execution
    ("T1569.002", "crowdstrike"): 75.0,
    ("T1569.002", "sentinelone"): 70.0,
    ("T1569.002", "sysmon"): 60.0,
    ("T1569.002", "cortex"): 65.0,
    ("T1569.002", "windows defender"): 40.0,

    # T1047 - Windows Management Instrumentation
    ("T1047", "crowdstrike"): 65.0,
    ("T1047", "sentinelone"): 60.0,
    ("T1047", "sysmon"): 55.0,
    ("T1047", "cortex"): 55.0,
    ("T1047", "windows defender"): 30.0,

    # T1548.002 - Bypass UAC
    ("T1548.002", "crowdstrike"): 80.0,
    ("T1548.002", "sentinelone"): 75.0,
    ("T1548.002", "cortex"): 70.0,
    ("T1548.002", "sysmon"): 60.0,
    ("T1548.002", "windows defender"): 55.0,

    # T1562.001 - Disable or Modify Tools
    ("T1562.001", "crowdstrike"): 95.0,
    ("T1562.001", "sentinelone"): 90.0,
    ("T1562.001", "cortex"): 90.0,
    ("T1562.001", "carbon black"): 85.0,
    ("T1562.001", "windows defender"): 75.0,

    # T1070.001 - Clear Windows Event Logs
    ("T1070.001", "crowdstrike"): 85.0,
    ("T1070.001", "sentinelone"): 80.0,
    ("T1070.001", "sysmon"): 70.0,
    ("T1070.001", "cortex"): 75.0,
    ("T1070.001", "windows defender"): 50.0,

    # T1027 - Obfuscated Files or Information
    ("T1027", "crowdstrike"): 60.0,
    ("T1027", "sentinelone"): 55.0,
    ("T1027", "windows defender"): 45.0,
    ("T1027", "cortex"): 50.0,

    # T1071.001 - Web Protocols (C2)
    ("T1071.001", "crowdstrike"): 55.0,
    ("T1071.001", "sentinelone"): 50.0,
    ("T1071.001", "cortex"): 50.0,
    ("T1071.001", "sysmon"): 40.0,
    ("T1071.001", "windows defender"): 15.0,

    # T1105 - Ingress Tool Transfer
    ("T1105", "crowdstrike"): 70.0,
    ("T1105", "sentinelone"): 65.0,
    ("T1105", "cortex"): 60.0,
    ("T1105", "sysmon"): 50.0,
    ("T1105", "windows defender"): 55.0,

    # T1078 - Valid Accounts
    ("T1078", "crowdstrike"): 30.0,
    ("T1078", "sentinelone"): 25.0,
    ("T1078", "cortex"): 30.0,
    ("T1078", "sysmon"): 20.0,
    ("T1078", "windows defender"): 10.0,

    # T1574.001 - DLL Search Order Hijacking
    ("T1574.001", "crowdstrike"): 65.0,
    ("T1574.001", "sentinelone"): 60.0,
    ("T1574.001", "sysmon"): 55.0,
    ("T1574.001", "cortex"): 55.0,
    ("T1574.001", "windows defender"): 30.0,

    # T1112 - Modify Registry
    ("T1112", "crowdstrike"): 55.0,
    ("T1112", "sentinelone"): 50.0,
    ("T1112", "sysmon"): 70.0,
    ("T1112", "cortex"): 50.0,
    ("T1112", "windows defender"): 25.0,

    # T1036.005 - Match Legitimate Name or Location (Masquerading)
    ("T1036.005", "crowdstrike"): 50.0,
    ("T1036.005", "sentinelone"): 45.0,
    ("T1036.005", "cortex"): 45.0,
    ("T1036.005", "sysmon"): 35.0,
    ("T1036.005", "windows defender"): 20.0,
}

# OPSEC rating risk multipliers applied to the base detection score.
_OPSEC_RATING_MULTIPLIERS: dict[str, float] = {
    OpsecRating.STEALTH: 0.4,
    OpsecRating.LOW: 0.6,
    OpsecRating.MEDIUM: 0.8,
    OpsecRating.HIGH: 1.0,
    OpsecRating.LOUD: 1.3,
}


class DetectionRiskScorer:
    """Scores the detection risk of a module against detected defenses.

    The scorer maintains a lookup table mapping
    ``(MITRE_technique, defense_product)`` pairs to base detection
    probabilities.  It factors in the module's OPSEC rating as a
    multiplier and returns a composite risk score.

    Usage::

        scorer = DetectionRiskScorer()
        risk = scorer.score(module, active_defenses=["CrowdStrike Falcon", "Sysmon"])
    """

    def __init__(self) -> None:
        self._map: dict[tuple[str, str], float] = dict(_TECHNIQUE_DEFENSE_MAP)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def score(
        self,
        module: Any,
        active_defenses: list[str] | None = None,
        posture: SecurityPosture | None = None,
    ) -> DetectionRisk:
        """Score a module's detection risk against active defenses.

        Parameters
        ----------
        module:
            A :class:`~winxploit.core.module_base.BaseModule` instance.
        active_defenses:
            Explicit list of defense product names.  When *posture* is
            also provided, the two lists are merged.
        posture:
            A :class:`~winxploit.opsec.security_detector.SecurityPosture`
            from a prior security scan.

        Returns
        -------
        DetectionRisk
            Composite risk assessment.
        """
        defenses = self._collect_defenses(active_defenses, posture)
        if not defenses:
            # No known defenses -- minimal risk.
            return DetectionRisk(
                score=max(5.0, _opsec_level_value(getattr(module, "opsec_rating", "medium")) * 3.0),
                level="low",
                detections=[],
                mitigations=["No active defenses detected; maintain general OPSEC."],
            )

        techniques: list[str] = getattr(module, "mitre_attack", []) or []
        opsec_rating: str = getattr(module, "opsec_rating", OpsecRating.MEDIUM)
        multiplier = _OPSEC_RATING_MULTIPLIERS.get(opsec_rating, 0.8)

        detections: list[tuple[str, str, float]] = []
        max_prob = 0.0

        for technique in techniques:
            for defense in defenses:
                prob = self._lookup_probability(technique, defense)
                if prob > 0:
                    adjusted = min(100.0, prob * multiplier)
                    detections.append((defense, technique, adjusted))
                    if adjusted > max_prob:
                        max_prob = adjusted

        # Composite score: weighted average between max and mean.
        if detections:
            mean_prob = sum(d[2] for d in detections) / len(detections)
            composite = 0.6 * max_prob + 0.4 * mean_prob
        else:
            # No known mappings -- use base OPSEC rating as baseline.
            base = _opsec_level_value(opsec_rating) * 12.0
            composite = min(50.0, base)

        # Factor in artifact count.
        artifacts: list[str] = getattr(module, "opsec_artifacts", []) or []
        artifact_penalty = min(15.0, len(artifacts) * 3.0)
        composite = min(100.0, composite + artifact_penalty)

        level = self._score_to_level(composite)
        mitigations = self._generate_mitigations(detections, opsec_rating, posture)

        return DetectionRisk(
            score=round(composite, 1),
            level=level,
            detections=detections,
            mitigations=mitigations,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _collect_defenses(
        self,
        explicit: list[str] | None,
        posture: SecurityPosture | None,
    ) -> list[str]:
        """Merge explicit defense names with posture-derived ones."""
        defenses: list[str] = []

        if explicit:
            defenses.extend(explicit)

        if posture:
            for product in posture.running_products:
                if product.name not in defenses:
                    defenses.append(product.name)
            if posture.has_sysmon and "Sysmon" not in defenses:
                defenses.append("Sysmon")

        return defenses

    def _lookup_probability(self, technique: str, defense: str) -> float:
        """Look up the detection probability for a technique-defense pair.

        The lookup uses case-insensitive substring matching against the
        defense keywords in the mapping table.

        Parameters
        ----------
        technique:
            MITRE ATT&CK technique ID (e.g. ``"T1003.001"``).
        defense:
            Product/defense name to check against.

        Returns
        -------
        float
            Base detection probability (0-100), or 0 if no mapping.
        """
        defense_lower = defense.lower()
        best = 0.0

        for (tech_id, defense_key), prob in self._map.items():
            if tech_id == technique and defense_key in defense_lower and prob > best:
                best = prob

        # Also try parent technique (e.g. T1055.001 -> T1055).
        if "." in technique:
            parent = technique.split(".")[0]
            for (tech_id, defense_key), prob in self._map.items():
                if tech_id == parent and defense_key in defense_lower:
                    # Parent match is slightly less specific.
                    adjusted = prob * 0.8
                    if adjusted > best:
                        best = adjusted

        return best

    @staticmethod
    def _score_to_level(score: float) -> str:
        """Convert a numeric risk score to a human-readable level."""
        if score >= 80.0:
            return "critical"
        if score >= 60.0:
            return "high"
        if score >= 35.0:
            return "medium"
        return "low"

    @staticmethod
    def _generate_mitigations(
        detections: list[tuple[str, str, float]],
        opsec_rating: str,
        posture: SecurityPosture | None,
    ) -> list[str]:
        """Generate mitigation suggestions based on detected risks."""
        mitigations: list[str] = []
        seen: set[str] = set()

        for defense, technique, prob in detections:
            defense_lower = defense.lower()

            if prob >= 80.0:
                key = f"high_risk_{technique}"
                if key not in seen:
                    seen.add(key)
                    mitigations.append(
                        f"High detection risk ({prob:.0f}%) for {technique} "
                        f"by {defense}. Consider alternative techniques."
                    )

            if "T1003" in technique and "crowdstrike" in defense_lower:
                key = "lsass_cs"
                if key not in seen:
                    seen.add(key)
                    mitigations.append(
                        "Use indirect credential access (e.g. nanodump with "
                        "direct syscalls or comsvcs.dll MiniDump) instead of "
                        "direct LSASS memory access."
                    )

            if "T1059.001" in technique:
                key = "powershell"
                if key not in seen:
                    seen.add(key)
                    mitigations.append(
                        "Apply AMSI bypass before PowerShell execution. "
                        "Consider using PowerShell via .NET System.Management.Automation "
                        "to avoid powershell.exe logging."
                    )

            if "T1055" in technique and prob >= 60.0:
                key = "injection"
                if key not in seen:
                    seen.add(key)
                    mitigations.append(
                        "Use process hollowing of a benign signed process, or "
                        "module stomping, instead of standard process injection."
                    )

        if posture and posture.has_sysmon:
            key = "sysmon_etw"
            if key not in seen:
                seen.add(key)
                mitigations.append(
                    "Sysmon detected. Consider patching ETW to blind Sysmon "
                    "event reporting before executing noisy operations."
                )

        if posture and posture.defender and posture.defender.tamper_protection:
            key = "tamper"
            if key not in seen:
                seen.add(key)
                mitigations.append(
                    "Tamper Protection is active. Defender cannot be disabled "
                    "without a PPL bypass. Plan accordingly."
                )

        if _opsec_level_value(opsec_rating) >= _opsec_level_value(OpsecRating.HIGH):
            key = "loud_general"
            if key not in seen:
                seen.add(key)
                mitigations.append(
                    "Module has a HIGH or LOUD OPSEC rating. Ensure you have "
                    "established persistence before running noisy operations."
                )

        return mitigations


# ---------------------------------------------------------------------------
# OPSECEngine
# ---------------------------------------------------------------------------


class OPSECEngine:
    """Central OPSEC decision engine for Winxploit.

    Combines the OPSEC profile, the security detector, and the
    detection-risk scorer to produce pre-flight assessments for any
    module before it runs.

    Parameters
    ----------
    security_detector:
        An optional :class:`~winxploit.opsec.security_detector.SecurityDetector`
        instance for querying target defenses.
    profile:
        The active :class:`~winxploit.opsec.profiles.base.OPSECProfile`.
        If ``None`` a permissive default is used.
    """

    def __init__(
        self,
        security_detector: SecurityDetector | None = None,
        profile: OPSECProfile | None = None,
    ) -> None:
        self._detector = security_detector
        self._profile = profile
        self._scorer = DetectionRiskScorer()
        self._cached_posture: SecurityPosture | None = None

    # ------------------------------------------------------------------
    # Profile management
    # ------------------------------------------------------------------

    def set_profile(self, profile: OPSECProfile) -> None:
        """Switch the active OPSEC profile.

        Parameters
        ----------
        profile:
            The new profile to enforce.
        """
        logger.info("OPSEC profile changed to '%s'", profile.name)
        self._profile = profile

    def get_profile(self) -> OPSECProfile | None:
        """Return the current OPSEC profile, or ``None`` if unset."""
        return self._profile

    # ------------------------------------------------------------------
    # Quick checks
    # ------------------------------------------------------------------

    def is_module_allowed(self, module: Any) -> bool:
        """Quick synchronous check whether a module is permitted.

        This performs only profile-level checks (no network queries).
        Use :meth:`preflight_check` for a comprehensive assessment.

        Parameters
        ----------
        module:
            A :class:`~winxploit.core.module_base.BaseModule` instance.

        Returns
        -------
        bool
            ``True`` if the module passes profile constraints.
        """
        if self._profile is None:
            return True

        profile = self._profile

        # Check OPSEC rating ceiling.
        module_level = _opsec_level_value(
            getattr(module, "opsec_rating", OpsecRating.MEDIUM)
        )
        max_level = _opsec_level_value(profile.max_opsec_level)
        if module_level > max_level:
            return False

        # Check blocked module names.
        module_name: str = getattr(module, "name", "")
        if module_name and module_name in profile.blocked_modules:
            return False

        # Check blocked MITRE techniques.
        techniques: list[str] = getattr(module, "mitre_attack", []) or []
        if profile.blocked_techniques:
            for tech in techniques:
                if tech in profile.blocked_techniques:
                    return False

        # Check technique whitelist (if non-empty, only listed are allowed).
        if profile.allowed_techniques:
            for tech in techniques:
                if tech not in profile.allowed_techniques:
                    return False

        return True

    # ------------------------------------------------------------------
    # Detection risk (public)
    # ------------------------------------------------------------------

    def get_detection_risk(
        self,
        module: Any,
        defense_posture: SecurityPosture | None = None,
    ) -> DetectionRisk:
        """Score a module's detection risk against a defense posture.

        Parameters
        ----------
        module:
            A :class:`~winxploit.core.module_base.BaseModule` instance.
        defense_posture:
            Security posture from a prior scan.

        Returns
        -------
        DetectionRisk
            Detailed risk assessment.
        """
        return self._scorer.score(module, posture=defense_posture)

    # ------------------------------------------------------------------
    # Preflight check (full assessment)
    # ------------------------------------------------------------------

    async def preflight_check(
        self,
        module: Any,
        session: Any | None = None,
    ) -> PreflightResult:
        """Run a comprehensive pre-flight OPSEC check for a module.

        Steps performed:

        1. Validate the module's OPSEC rating against the profile ceiling.
        2. Check for blocked techniques and module names.
        3. If a *session* is provided and a security detector is configured,
           query the target for its defense posture.
        4. Score the detection risk.
        5. Generate warnings and recommendations.
        6. Determine whether the operation should proceed, warn, or block.

        Parameters
        ----------
        module:
            A :class:`~winxploit.core.module_base.BaseModule` instance.
        session:
            An optional active session to the target host.  When
            provided, the engine will query the target's security
            posture for a more accurate assessment.

        Returns
        -------
        PreflightResult
            Comprehensive preflight assessment.
        """
        result = PreflightResult()
        warnings: list[str] = []
        recommendations: list[str] = []

        module_name: str = getattr(module, "name", "<unknown>")
        opsec_rating: str = getattr(module, "opsec_rating", OpsecRating.MEDIUM)
        techniques: list[str] = getattr(module, "mitre_attack", []) or []
        artifacts: list[str] = getattr(module, "opsec_artifacts", []) or []
        cleanup_supported: bool = getattr(module, "cleanup_supported", False)

        logger.info(
            "Preflight check for module '%s' (opsec=%s, techniques=%s)",
            module_name,
            opsec_rating,
            techniques,
        )

        # ------------------------------------------------------------------
        # Step 1: Profile-level validation
        # ------------------------------------------------------------------
        if self._profile is not None:
            profile = self._profile

            # OPSEC rating ceiling.
            module_level = _opsec_level_value(opsec_rating)
            max_level = _opsec_level_value(profile.max_opsec_level)

            if module_level > max_level:
                result.allowed = False
                result.blocking_reason = (
                    f"Module OPSEC rating '{opsec_rating}' exceeds profile "
                    f"maximum '{profile.max_opsec_level}' "
                    f"(profile: {profile.name})"
                )
                logger.warning("Preflight BLOCKED: %s", result.blocking_reason)

            # Blocked module names.
            if module_name in profile.blocked_modules:
                result.allowed = False
                result.blocking_reason = (
                    f"Module '{module_name}' is explicitly blocked by "
                    f"profile '{profile.name}'"
                )
                logger.warning("Preflight BLOCKED: %s", result.blocking_reason)

            # Blocked techniques.
            for tech in techniques:
                if tech in profile.blocked_techniques:
                    result.allowed = False
                    result.blocking_reason = (
                        f"Technique {tech} is blocked by profile "
                        f"'{profile.name}'"
                    )
                    logger.warning("Preflight BLOCKED: %s", result.blocking_reason)
                    break

            # Allowed techniques whitelist.
            if profile.allowed_techniques:
                disallowed = [
                    t for t in techniques
                    if t not in profile.allowed_techniques
                ]
                if disallowed:
                    result.allowed = False
                    result.blocking_reason = (
                        f"Techniques {disallowed} are not in the allowed list "
                        f"for profile '{profile.name}'"
                    )
                    logger.warning("Preflight BLOCKED: %s", result.blocking_reason)

            # Cleanup requirement.
            if profile.require_cleanup and not cleanup_supported:
                warnings.append(
                    f"Profile '{profile.name}' requires cleanup support, "
                    f"but module '{module_name}' does not support cleanup."
                )

            # Artifact count warning.
            if profile.max_artifacts > 0 and len(artifacts) > profile.max_artifacts:
                warnings.append(
                    f"Module creates {len(artifacts)} artifacts, exceeding "
                    f"profile limit of {profile.max_artifacts}."
                )

            # Loud module confirmation.
            if (
                profile.require_confirmation_for_loud
                and _opsec_level_value(opsec_rating) >= _opsec_level_value(OpsecRating.HIGH)
            ):
                warnings.append(
                    f"Module '{module_name}' has a {opsec_rating.upper()} OPSEC "
                    f"rating. Manual confirmation required by profile."
                )
        else:
            # No profile -- permissive mode.
            warnings.append(
                "No OPSEC profile configured. Running in permissive mode."
            )

        # Early return if already blocked by profile.
        if not result.allowed:
            result.warnings = warnings
            result.recommendations = recommendations
            result.risk_score = 100.0
            result.risk_level = "critical"
            return result

        # ------------------------------------------------------------------
        # Step 2: Query target defense posture (if session available)
        # ------------------------------------------------------------------
        posture: SecurityPosture | None = self._cached_posture
        defense_summary: dict[str, Any] = {}

        if session is not None and self._detector is not None:
            try:
                posture = await self._detector.detect_all(session)
                self._cached_posture = posture
                logger.info(
                    "Security posture for %s: %s",
                    getattr(session, "host", "unknown"),
                    posture.overall_risk,
                )
            except Exception as exc:
                logger.warning(
                    "Failed to detect security posture: %s. "
                    "Proceeding with cached or unknown posture.",
                    exc,
                )

        if posture is not None:
            defense_summary = {
                "has_edr": posture.has_edr,
                "has_av": posture.has_av,
                "has_sysmon": posture.has_sysmon,
                "overall_risk": posture.overall_risk,
                "product_count": len(posture.products),
                "running_products": [
                    p.name for p in posture.running_products
                ],
            }
            if posture.defender:
                defense_summary["defender_rtp"] = posture.defender.real_time_protection
                defense_summary["defender_tamper"] = posture.defender.tamper_protection

        result.defense_summary = defense_summary

        # ------------------------------------------------------------------
        # Step 3: Score detection risk
        # ------------------------------------------------------------------
        detection_risk = self._scorer.score(module, posture=posture)
        result.detection_risk = detection_risk
        result.risk_score = detection_risk.score
        result.risk_level = detection_risk.level

        # ------------------------------------------------------------------
        # Step 4: Generate warnings
        # ------------------------------------------------------------------

        # Add artifact-specific warnings.
        if artifacts:
            warnings.append(
                f"Module will create {len(artifacts)} artifact(s): "
                f"{', '.join(artifacts[:5])}"
                + (f" (+{len(artifacts) - 5} more)" if len(artifacts) > 5 else "")
            )

        if not cleanup_supported:
            warnings.append(
                "Module does not support automatic cleanup. "
                "Manual artifact removal may be required."
            )

        # Add defense-specific warnings.
        if posture and posture.has_edr:
            edr_names = ", ".join(p.name for p in posture.edr_products)
            warnings.append(
                f"Active EDR detected on target: {edr_names}. "
                f"Detection risk is elevated."
            )

        if posture and posture.has_sysmon:
            warnings.append(
                "Sysmon is active on the target. Process creation, "
                "network connections, and file operations are likely logged."
            )

        if posture and posture.defender and posture.defender.tamper_protection:
            warnings.append(
                "Windows Defender Tamper Protection is enabled. "
                "Defender cannot be trivially disabled."
            )

        # Technique-specific warnings.
        for tech in techniques:
            if tech == "T1003.001" and posture and posture.has_edr:
                warnings.append(
                    "LSASS credential dumping (T1003.001) against a target "
                    "with active EDR is extremely high risk."
                )
            if tech == "T1562.001":
                warnings.append(
                    "Technique T1562.001 (Disable/Modify Tools) is closely "
                    "monitored by all major security products."
                )

        # ------------------------------------------------------------------
        # Step 5: Collect recommendations from detection risk mitigations
        # ------------------------------------------------------------------
        recommendations.extend(detection_risk.mitigations)

        if cleanup_supported:
            recommendations.append(
                "Module supports cleanup. Run cleanup immediately after "
                "execution to remove artifacts."
            )

        # ------------------------------------------------------------------
        # Step 6: Determine final decision via profile thresholds
        # ------------------------------------------------------------------
        if self._profile is not None:
            profile = self._profile

            if result.risk_score >= profile.block_threshold:
                result.allowed = False
                result.blocking_reason = (
                    f"Risk score {result.risk_score:.1f} exceeds blocking "
                    f"threshold {profile.block_threshold} for profile "
                    f"'{profile.name}'"
                )
                logger.warning("Preflight BLOCKED: %s", result.blocking_reason)

        result.warnings = warnings
        result.recommendations = recommendations

        logger.info(
            "Preflight result for '%s': %s (score=%.1f, level=%s)",
            module_name,
            "ALLOWED" if result.allowed else "BLOCKED",
            result.risk_score,
            result.risk_level,
        )

        return result

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------

    def clear_posture_cache(self) -> None:
        """Clear the cached security posture so the next preflight re-scans."""
        self._cached_posture = None
        logger.debug("Security posture cache cleared")

    def set_cached_posture(self, posture: SecurityPosture) -> None:
        """Manually inject a security posture (useful for testing).

        Parameters
        ----------
        posture:
            A pre-computed :class:`SecurityPosture` to use.
        """
        self._cached_posture = posture

    def __repr__(self) -> str:
        profile_name = self._profile.name if self._profile else "None"
        has_detector = self._detector is not None
        return (
            f"<OPSECEngine profile={profile_name!r} "
            f"detector={'yes' if has_detector else 'no'} "
            f"cached_posture={'yes' if self._cached_posture else 'no'}>"
        )
