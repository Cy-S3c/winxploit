"""
winxploit.attack_path.path_scorer - Attack Path Scoring & Ranking Engine
========================================================================

Scores individual escalation edges and complete attack paths against a
multi-dimensional model that considers reliability, OPSEC cost, speed,
and detection risk.  Supports predefined scoring presets (BALANCED,
STEALTH_FIRST, SPEED_FIRST, RELIABILITY_FIRST) and custom weight
configurations.

The detection risk model cross-references module MITRE ATT&CK technique
IDs against known defence product detection capabilities to estimate
how likely each step is to trigger an alert.

Usage::

    from winxploit.attack_path.path_scorer import PathScorer, ScoringWeights

    scorer = PathScorer()
    ranked = scorer.rank_paths(paths, top_n=5)
    for entry in ranked:
        print(entry.explanation)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import Any

from winxploit.attack_path.graph_builder import (
    EscalationEdge,
)
from winxploit.attack_path.path_computer import AttackPath

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OPSEC cost model constants
# ---------------------------------------------------------------------------

# Per-artifact-type weights for the OPSEC cost formula:
#   disk_writes * 3 + process_creation * 2 + network_traffic * 1
#   + event_log * 2 + registry_mods * 2
OPSEC_ARTIFACT_WEIGHTS: dict[str, float] = {
    "disk_write": 3.0,
    "disk_writes": 3.0,
    "file_create": 3.0,
    "file_drop": 3.0,
    "process_creation": 2.0,
    "process_create": 2.0,
    "child_process": 2.0,
    "network_traffic": 1.0,
    "network_connection": 1.0,
    "smb_traffic": 1.0,
    "event_log": 2.0,
    "event_log_entry": 2.0,
    "windows_event": 2.0,
    "registry_mod": 2.0,
    "registry_modification": 2.0,
    "registry_write": 2.0,
    "service_install": 3.0,
    "driver_load": 3.5,
    "named_pipe": 1.5,
    "wmi_query": 1.0,
    "com_object": 1.5,
    "scheduled_task": 2.5,
    "token_manipulation": 1.0,
}

# Technique-to-detection mapping: MITRE ATT&CK IDs known to be detected
# by common security products.  Values are detection probability estimates.
_TECHNIQUE_DETECTION_RATES: dict[str, float] = {
    # Credential access
    "T1003": 0.85,       # OS Credential Dumping
    "T1003.001": 0.90,   # LSASS Memory
    "T1003.002": 0.60,   # Security Account Manager
    "T1003.003": 0.55,   # NTDS
    "T1003.004": 0.40,   # LSA Secrets
    "T1003.006": 0.70,   # DCSync
    "T1558.003": 0.35,   # Kerberoasting
    "T1558.004": 0.30,   # AS-REP Roasting
    # Privilege escalation
    "T1134": 0.45,       # Access Token Manipulation
    "T1134.001": 0.50,   # Token Impersonation/Theft
    "T1134.002": 0.55,   # Create Process with Token
    "T1134.005": 0.35,   # SID-History Injection
    "T1068": 0.60,       # Exploitation for Privilege Escalation
    "T1547.001": 0.65,   # Registry Run Keys
    "T1543.003": 0.55,   # Windows Service
    "T1053.005": 0.50,   # Scheduled Task
    "T1574.001": 0.40,   # DLL Search Order Hijacking
    "T1574.002": 0.45,   # DLL Side-Loading
    "T1548.002": 0.50,   # UAC Bypass
    # Defense evasion
    "T1055": 0.70,       # Process Injection
    "T1055.001": 0.75,   # Dynamic-link Library Injection
    "T1055.003": 0.65,   # Thread Execution Hijacking
    "T1055.012": 0.60,   # Process Hollowing
    "T1218": 0.40,       # System Binary Proxy Execution
    "T1218.003": 0.45,   # CMSTP
    "T1218.011": 0.35,   # Rundll32
    "T1562.001": 0.80,   # Disable or Modify Tools
    # Lateral movement
    "T1021.002": 0.50,   # SMB/Windows Admin Shares
    "T1021.003": 0.45,   # DCOM
    "T1021.006": 0.40,   # Windows Remote Management
    "T1047": 0.55,       # WMI
    "T1569.002": 0.60,   # Service Execution
}

# Reliability string-to-numeric mapping.
_RELIABILITY_SCORES: dict[str, float] = {
    "stable": 0.90,
    "experimental": 0.55,
    "deprecated": 0.20,
}

# OS version compatibility factors.
_OS_COMPATIBILITY_FACTORS: dict[str, float] = {
    "windows_10": 0.90,
    "windows_11": 0.85,
    "windows_server_2016": 0.92,
    "windows_server_2019": 0.90,
    "windows_server_2022": 0.85,
    "windows_7": 0.95,
    "windows_8": 0.93,
    "windows_server_2012": 0.94,
}


# ---------------------------------------------------------------------------
# Scoring weights dataclass & presets
# ---------------------------------------------------------------------------


@dataclass
class ScoringWeights:
    """Configurable weight vector for the path scoring model.

    All weights are non-negative floats.  Higher values increase the
    influence of the corresponding dimension on the final score.  The
    weights are normalised internally, so only their *ratios* matter.

    Attributes:
        reliability_weight:     Importance of module success probability.
        opsec_weight:           Importance of operational security cost.
        speed_weight:           Importance of execution speed.
        detection_risk_weight:  Importance of detection risk avoidance.
    """

    reliability_weight: float = 1.0
    opsec_weight: float = 1.0
    speed_weight: float = 1.0
    detection_risk_weight: float = 1.0

    def __post_init__(self) -> None:
        for attr in (
            "reliability_weight",
            "opsec_weight",
            "speed_weight",
            "detection_risk_weight",
        ):
            val = getattr(self, attr)
            if val < 0:
                raise ValueError(f"{attr} must be >= 0, got {val}")

    @property
    def total(self) -> float:
        """Sum of all weights."""
        return (
            self.reliability_weight
            + self.opsec_weight
            + self.speed_weight
            + self.detection_risk_weight
        )

    @property
    def normalised(self) -> tuple[float, float, float, float]:
        """Return weights normalised to sum to 1.0.

        Returns:
            A 4-tuple ``(reliability, opsec, speed, detection_risk)``.
        """
        t = self.total
        if t == 0:
            return (0.25, 0.25, 0.25, 0.25)
        return (
            self.reliability_weight / t,
            self.opsec_weight / t,
            self.speed_weight / t,
            self.detection_risk_weight / t,
        )

    def to_dict(self) -> dict[str, float]:
        """Return a JSON-safe dictionary representation."""
        return {
            "reliability_weight": self.reliability_weight,
            "opsec_weight": self.opsec_weight,
            "speed_weight": self.speed_weight,
            "detection_risk_weight": self.detection_risk_weight,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoringWeights:
        """Reconstruct from a dictionary."""
        return cls(
            reliability_weight=data.get("reliability_weight", 1.0),
            opsec_weight=data.get("opsec_weight", 1.0),
            speed_weight=data.get("speed_weight", 1.0),
            detection_risk_weight=data.get("detection_risk_weight", 1.0),
        )


# Predefined weight presets.
BALANCED = ScoringWeights(
    reliability_weight=1.0,
    opsec_weight=1.0,
    speed_weight=1.0,
    detection_risk_weight=1.0,
)

STEALTH_FIRST = ScoringWeights(
    reliability_weight=0.5,
    opsec_weight=3.0,
    speed_weight=0.3,
    detection_risk_weight=3.0,
)

SPEED_FIRST = ScoringWeights(
    reliability_weight=0.8,
    opsec_weight=0.3,
    speed_weight=3.0,
    detection_risk_weight=0.3,
)

RELIABILITY_FIRST = ScoringWeights(
    reliability_weight=3.0,
    opsec_weight=0.5,
    speed_weight=0.5,
    detection_risk_weight=0.8,
)


# ---------------------------------------------------------------------------
# Scored path entry
# ---------------------------------------------------------------------------


@dataclass
class ScoredPath:
    """A scored and annotated attack path, ready for ranking.

    Attributes:
        path:              The underlying :class:`AttackPath`.
        overall_score:     Composite score (higher is better, 0-100 scale).
        reliability_score: Reliability dimension score (0-100).
        opsec_score:       OPSEC dimension score (0-100, lower cost = higher score).
        speed_score:       Speed dimension score (0-100, faster = higher).
        detection_score:   Detection risk score (0-100, lower risk = higher).
        explanation:       Human-readable explanation of the ranking.
        edge_scores:       Per-edge score breakdown.
        rank:              Assigned rank (1-based, 0 if unranked).
    """

    path: AttackPath
    overall_score: float = 0.0
    reliability_score: float = 0.0
    opsec_score: float = 0.0
    speed_score: float = 0.0
    detection_score: float = 0.0
    explanation: str = ""
    edge_scores: list[dict[str, Any]] = field(default_factory=list)
    rank: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "rank": self.rank,
            "overall_score": round(self.overall_score, 2),
            "reliability_score": round(self.reliability_score, 2),
            "opsec_score": round(self.opsec_score, 2),
            "speed_score": round(self.speed_score, 2),
            "detection_score": round(self.detection_score, 2),
            "explanation": self.explanation,
            "path": self.path.to_dict(),
            "edge_scores": self.edge_scores,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoredPath:
        """Reconstruct from a dictionary."""
        return cls(
            path=AttackPath.from_dict(data.get("path", {})),
            overall_score=data.get("overall_score", 0.0),
            reliability_score=data.get("reliability_score", 0.0),
            opsec_score=data.get("opsec_score", 0.0),
            speed_score=data.get("speed_score", 0.0),
            detection_score=data.get("detection_score", 0.0),
            explanation=data.get("explanation", ""),
            edge_scores=data.get("edge_scores", []),
            rank=data.get("rank", 0),
        )


# ---------------------------------------------------------------------------
# PathScorer
# ---------------------------------------------------------------------------


class PathScorer:
    """Multi-dimensional scoring engine for attack paths.

    Evaluates each edge along four dimensions -- reliability, OPSEC cost,
    speed, and detection risk -- then aggregates to a path-level score.
    Supports customisable weights and defence-posture-aware scoring.

    Example::

        scorer = PathScorer(weights=STEALTH_FIRST)
        scored = scorer.score_path(path)
        print(f"Score: {scored.overall_score:.1f}/100")

        ranked = scorer.rank_paths(all_paths, top_n=3)
        for entry in ranked:
            print(f"#{entry.rank}: {entry.overall_score:.1f} -- {entry.explanation}")
    """

    def __init__(
        self,
        *,
        weights: ScoringWeights | None = None,
        defense_posture: dict[str, Any] | None = None,
    ) -> None:
        """Initialise the scorer.

        Args:
            weights:         Scoring weight configuration.  Defaults to
                             :data:`BALANCED`.
            defense_posture: Optional defence posture dictionary
                             (e.g. from ``SecurityPosture.to_dict()``).
                             Used to refine detection risk estimates.
        """
        self.weights: ScoringWeights = weights or BALANCED
        self.defense_posture: dict[str, Any] = defense_posture or {}

    # -- Public API ----------------------------------------------------------

    def score_edge(
        self,
        edge: EscalationEdge,
        defense_posture: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Score a single escalation edge across all dimensions.

        Args:
            edge:             The edge to score.
            defense_posture:  Optional override for defence posture.

        Returns:
            A dictionary with keys ``"reliability"``, ``"opsec"``,
            ``"speed"``, ``"detection_risk"``, ``"overall"``, and
            ``"details"`` (a human-readable breakdown string).
        """
        posture = defense_posture or self.defense_posture

        reliability = self._score_reliability(edge)
        opsec = self._score_opsec(edge)
        speed = self._score_speed(edge)
        detection = self._score_detection_risk(edge, posture)

        rw, ow, sw, dw = self.weights.normalised
        overall = (
            rw * reliability
            + ow * opsec
            + sw * speed
            + dw * detection
        )

        details = (
            f"reliability={reliability:.1f}, opsec={opsec:.1f}, "
            f"speed={speed:.1f}, detection={detection:.1f} -> "
            f"overall={overall:.1f}"
        )

        return {
            "module_name": edge.module_name,
            "reliability": round(reliability, 2),
            "opsec": round(opsec, 2),
            "speed": round(speed, 2),
            "detection_risk": round(detection, 2),
            "overall": round(overall, 2),
            "details": details,
        }

    def score_path(self, path: AttackPath) -> ScoredPath:
        """Score an entire attack path.

        The path score is the *average* of individual edge scores,
        with a penalty applied for longer paths (each additional hop
        beyond the first reduces the score by a small factor).

        Args:
            path: The attack path to score.

        Returns:
            A :class:`ScoredPath` with full dimensional breakdown.
        """
        if not path.edges:
            return ScoredPath(
                path=path,
                explanation="Empty path -- no edges to score.",
            )

        edge_scores: list[dict[str, Any]] = []
        sum_reliability = 0.0
        sum_opsec = 0.0
        sum_speed = 0.0
        sum_detection = 0.0

        for edge in path.edges:
            es = self.score_edge(edge)
            edge_scores.append(es)
            sum_reliability += es["reliability"]
            sum_opsec += es["opsec"]
            sum_speed += es["speed"]
            sum_detection += es["detection_risk"]

        n = len(path.edges)
        avg_reliability = sum_reliability / n
        avg_opsec = sum_opsec / n
        avg_speed = sum_speed / n
        avg_detection = sum_detection / n

        # Hop penalty: each hop beyond 1 reduces score by 3%.
        hop_penalty = max(0.0, 1.0 - 0.03 * (n - 1))

        # Cumulative probability bonus/penalty.
        prob_factor = self._probability_factor(path.cumulative_prob)

        rw, ow, sw, dw = self.weights.normalised
        raw_score = (
            rw * avg_reliability
            + ow * avg_opsec
            + sw * avg_speed
            + dw * avg_detection
        )
        overall = raw_score * hop_penalty * prob_factor

        # Clamp to [0, 100].
        overall = max(0.0, min(100.0, overall))

        explanation = self._build_path_explanation(
            path, overall, avg_reliability, avg_opsec, avg_speed, avg_detection,
            hop_penalty, prob_factor,
        )

        scored = ScoredPath(
            path=path,
            overall_score=round(overall, 2),
            reliability_score=round(avg_reliability, 2),
            opsec_score=round(avg_opsec, 2),
            speed_score=round(avg_speed, 2),
            detection_score=round(avg_detection, 2),
            explanation=explanation,
            edge_scores=edge_scores,
        )

        # Also set the score on the path itself.
        path.total_score = scored.overall_score
        return scored

    def rank_paths(
        self,
        paths: list[AttackPath],
        *,
        top_n: int = 5,
    ) -> list[ScoredPath]:
        """Score, rank, and return the top-N attack paths.

        Args:
            paths: List of candidate attack paths.
            top_n: Maximum number of paths to return (default 5).

        Returns:
            A sorted list of :class:`ScoredPath` objects (best first),
            truncated to *top_n*.
        """
        if not paths:
            return []

        scored: list[ScoredPath] = []
        for path in paths:
            sp = self.score_path(path)
            scored.append(sp)

        # Sort by overall score descending.
        scored.sort(key=lambda s: s.overall_score, reverse=True)

        # Assign ranks and truncate.
        result: list[ScoredPath] = []
        for i, sp in enumerate(scored[:top_n]):
            sp.rank = i + 1
            result.append(sp)

        logger.info(
            "Ranked %d paths, returning top %d", len(scored), len(result),
        )
        return result

    # -- Dimension scoring: reliability --------------------------------------

    def _score_reliability(self, edge: EscalationEdge) -> float:
        """Score edge reliability on a 0-100 scale.

        Components:
        - Base reliability from module reliability rating.
        - OS compatibility factor (if available in metadata).
        - Patch factor (if available in metadata).
        - Environment factor (prerequisites met).

        Formula::

            score = base * os_compat * patch_factor * env_factor * 100
        """
        base = _RELIABILITY_SCORES.get(edge.reliability, 0.55)
        os_compat = edge.metadata.get("os_compatibility", 1.0)
        patch_factor = edge.metadata.get("patch_factor", 1.0)
        env_factor = 1.0 if edge.metadata.get("prerequisites_met", True) else 0.3

        # Also factor in the explicit success probability.
        prob_boost = 0.5 + 0.5 * edge.success_probability

        raw = base * os_compat * patch_factor * env_factor * prob_boost * 100.0
        return max(0.0, min(100.0, raw))

    # -- Dimension scoring: OPSEC cost ---------------------------------------

    def _score_opsec(self, edge: EscalationEdge) -> float:
        """Score edge OPSEC on a 0-100 scale (lower cost = higher score).

        Uses the artifact-based cost model when artifact metadata is
        available, otherwise falls back to the edge's ``opsec_cost``
        field.

        OPSEC cost model::

            cost = disk_writes * 3 + process_creation * 2
                 + network_traffic * 1 + event_log * 2
                 + registry_mods * 2
        """
        artifacts = edge.metadata.get("opsec_artifacts", [])
        if artifacts:
            raw_cost = 0.0
            for artifact in artifacts:
                artifact_lower = artifact.lower().replace(" ", "_")
                weight = OPSEC_ARTIFACT_WEIGHTS.get(artifact_lower, 1.5)
                raw_cost += weight
            # Normalise: max plausible cost is ~30 (10 artifacts at 3 each).
            normalised_cost = min(raw_cost / 30.0, 1.0)
        else:
            # Fall back to the edge's opsec_cost (scale: 0-15).
            normalised_cost = min(edge.opsec_cost / 15.0, 1.0)

        # Invert: low cost = high score.
        return max(0.0, (1.0 - normalised_cost) * 100.0)

    # -- Dimension scoring: speed --------------------------------------------

    def _score_speed(self, edge: EscalationEdge) -> float:
        """Score edge speed on a 0-100 scale (faster = higher score).

        Normalised against a maximum of 120 seconds.
        """
        normalised_time = min(edge.speed_estimate / 120.0, 1.0)
        return max(0.0, (1.0 - normalised_time) * 100.0)

    # -- Dimension scoring: detection risk -----------------------------------

    def _score_detection_risk(
        self,
        edge: EscalationEdge,
        defense_posture: dict[str, Any],
    ) -> float:
        """Score detection risk on a 0-100 scale (lower risk = higher score).

        Cross-references the edge's MITRE ATT&CK techniques against known
        defence product detection rates.  If a security posture is provided,
        the detection rates are amplified for products that are known to be
        active on the target.
        """
        if not edge.mitre_techniques:
            # No technique data -- assume moderate risk.
            return 60.0

        # Base detection probability: max across all techniques.
        max_detection = 0.0
        for technique in edge.mitre_techniques:
            rate = _TECHNIQUE_DETECTION_RATES.get(technique, 0.25)
            if rate > max_detection:
                max_detection = rate

        # Defence posture amplification.
        posture_multiplier = self._compute_posture_multiplier(defense_posture)
        adjusted_detection = min(max_detection * posture_multiplier, 1.0)

        # Invert: low detection risk = high score.
        return max(0.0, (1.0 - adjusted_detection) * 100.0)

    def _compute_posture_multiplier(
        self, defense_posture: dict[str, Any],
    ) -> float:
        """Compute a multiplier based on target defence posture.

        Returns a float >= 1.0 that amplifies detection probability when
        advanced security products are present.
        """
        if not defense_posture:
            return 1.0

        multiplier = 1.0

        # EDR presence significantly increases detection risk.
        has_edr = defense_posture.get("has_edr", False)
        if has_edr:
            multiplier += 0.4

        # Sysmon presence increases detection for many technique types.
        sysmon = defense_posture.get("sysmon", {})
        if isinstance(sysmon, dict) and sysmon.get("installed", False):
            events = sysmon.get("monitored_events", [])
            # More monitored events = higher risk.
            event_factor = min(len(events) / 20.0, 0.3)
            multiplier += event_factor

        # Active AV.
        has_av = defense_posture.get("has_av", False)
        if has_av:
            multiplier += 0.15

        # Overall risk rating.
        risk_level = defense_posture.get("overall_risk", "minimal")
        risk_boosts = {
            "extreme": 0.3,
            "high": 0.2,
            "moderate": 0.1,
            "low": 0.05,
            "minimal": 0.0,
        }
        multiplier += risk_boosts.get(risk_level, 0.0)

        return multiplier

    # -- Probability factor --------------------------------------------------

    @staticmethod
    def _probability_factor(cumulative_prob: float) -> float:
        """Convert cumulative probability to a multiplicative factor.

        Paths with very low cumulative probability are penalised
        significantly.  The factor ranges from ~0.3 (near-zero
        probability) to 1.0 (high probability).
        """
        if cumulative_prob <= 0.0:
            return 0.3
        if cumulative_prob >= 0.8:
            return 1.0
        # Logarithmic scaling in the middle range.
        return max(0.3, 0.5 + 0.5 * math.log(1 + cumulative_prob * 4) / math.log(5))

    # -- Explanation builder -------------------------------------------------

    def _build_path_explanation(
        self,
        path: AttackPath,
        overall: float,
        avg_reliability: float,
        avg_opsec: float,
        avg_speed: float,
        avg_detection: float,
        hop_penalty: float,
        prob_factor: float,
    ) -> str:
        """Build a human-readable explanation for a scored path."""
        modules = " -> ".join(e.module_name for e in path.edges)
        lines = [
            f"Path: {modules}",
            f"Overall score: {overall:.1f}/100",
            f"  Reliability:    {avg_reliability:.1f}/100",
            f"  OPSEC safety:   {avg_opsec:.1f}/100",
            f"  Speed:          {avg_speed:.1f}/100",
            f"  Detection risk: {avg_detection:.1f}/100",
            f"  Hop count:      {path.hop_count} (penalty factor: {hop_penalty:.2f})",
            f"  Cum. probability: {path.cumulative_prob:.1%} (factor: {prob_factor:.2f})",
        ]

        # Highlight strengths and weaknesses.
        scores = {
            "Reliability": avg_reliability,
            "OPSEC safety": avg_opsec,
            "Speed": avg_speed,
            "Detection risk": avg_detection,
        }
        best = max(scores, key=scores.get)  # type: ignore[arg-type]
        worst = min(scores, key=scores.get)  # type: ignore[arg-type]
        lines.append(f"  Strongest dimension: {best} ({scores[best]:.1f})")
        lines.append(f"  Weakest dimension:   {worst} ({scores[worst]:.1f})")

        return "\n".join(lines)

    # -- Utility: recompute OPSEC from artifacts -----------------------------

    @staticmethod
    def compute_opsec_cost_from_artifacts(
        artifacts: list[str],
    ) -> float:
        """Compute a raw OPSEC cost from a list of artifact type strings.

        This implements the formula::

            cost = sum(artifact_weight for each artifact)

        Where weights are defined in :data:`OPSEC_ARTIFACT_WEIGHTS`.

        Args:
            artifacts: List of artifact type identifiers.

        Returns:
            The total OPSEC cost as a float.
        """
        total = 0.0
        for artifact in artifacts:
            key = artifact.lower().replace(" ", "_")
            total += OPSEC_ARTIFACT_WEIGHTS.get(key, 1.5)
        return round(total, 2)

    @staticmethod
    def get_technique_detection_rate(technique_id: str) -> float:
        """Look up the base detection rate for a MITRE ATT&CK technique.

        Args:
            technique_id: MITRE ATT&CK technique identifier (e.g. ``"T1003"``).

        Returns:
            Detection probability as a float in [0.0, 1.0].
            Returns 0.25 for unknown techniques.
        """
        return _TECHNIQUE_DETECTION_RATES.get(technique_id, 0.25)

    @staticmethod
    def get_preset(name: str) -> ScoringWeights:
        """Retrieve a predefined scoring weight preset by name.

        Args:
            name: One of ``"balanced"``, ``"stealth_first"``,
                  ``"speed_first"``, or ``"reliability_first"``
                  (case-insensitive).

        Returns:
            The corresponding :class:`ScoringWeights` instance.

        Raises:
            ValueError: If the preset name is not recognised.
        """
        presets: dict[str, ScoringWeights] = {
            "balanced": BALANCED,
            "stealth_first": STEALTH_FIRST,
            "stealth": STEALTH_FIRST,
            "speed_first": SPEED_FIRST,
            "speed": SPEED_FIRST,
            "fast": SPEED_FIRST,
            "reliability_first": RELIABILITY_FIRST,
            "reliability": RELIABILITY_FIRST,
            "reliable": RELIABILITY_FIRST,
        }
        key = name.strip().lower()
        if key not in presets:
            available = ", ".join(sorted(presets))
            raise ValueError(
                f"Unknown preset {name!r}.  Available: {available}"
            )
        return presets[key]
