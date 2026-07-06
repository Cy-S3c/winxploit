"""
winxploit.attack_path.path_recommender - Intelligent Path Recommendation
========================================================================

Orchestrates path computation, scoring, ranking, and explanation to
produce actionable privilege escalation recommendations.  Integrates
OPSEC profile constraints, defence posture data, and user-specified
preferences into a single ``recommend()`` call.

Produces Rich-compatible output for terminal display including path
comparison tables and step-by-step breakdowns with OPSEC annotations.

Usage::

    from winxploit.attack_path.path_recommender import PathRecommender
    from winxploit.attack_path.graph_builder import AttackGraph

    recommender = PathRecommender()
    results = recommender.recommend(graph, source_id, target_id, profile="stealth")
    for r in results:
        print(r.explanation)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from winxploit.attack_path.graph_builder import (
    AttackGraph,
    EdgeStatus,
    EscalationEdge,
)
from winxploit.attack_path.path_computer import AttackPath, PathComputer
from winxploit.attack_path.path_scorer import (
    BALANCED,
    PathScorer,
    ScoredPath,
    ScoringWeights,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OPSEC profile constraint model
# ---------------------------------------------------------------------------


@dataclass
class OpsecProfile:
    """Operational security profile constraining path selection.

    Attributes:
        name:              Human-readable profile name.
        blocked_modules:   Module names that must NOT be used.
        blocked_techniques: MITRE ATT&CK techniques that must NOT be used.
        max_opsec_cost:    Maximum cumulative OPSEC cost allowed for a path.
        max_detection_risk: Maximum per-edge detection risk (0-100).
        require_cleanup:   If ``True``, only modules with cleanup support
                           are allowed.
        max_hops:          Maximum number of escalation steps.
        allowed_hosts:     If non-empty, only edges targeting these hosts
                           are permitted.
        scoring_preset:    Name of the scoring weight preset to use.
    """

    name: str = "default"
    blocked_modules: list[str] = field(default_factory=list)
    blocked_techniques: list[str] = field(default_factory=list)
    max_opsec_cost: float = float("inf")
    max_detection_risk: float = 100.0
    require_cleanup: bool = False
    max_hops: int = 10
    allowed_hosts: list[str] = field(default_factory=list)
    scoring_preset: str = "balanced"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "name": self.name,
            "blocked_modules": self.blocked_modules,
            "blocked_techniques": self.blocked_techniques,
            "max_opsec_cost": self.max_opsec_cost
            if self.max_opsec_cost != float("inf")
            else None,
            "max_detection_risk": self.max_detection_risk,
            "require_cleanup": self.require_cleanup,
            "max_hops": self.max_hops,
            "allowed_hosts": self.allowed_hosts,
            "scoring_preset": self.scoring_preset,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OpsecProfile:
        """Reconstruct from a dictionary."""
        max_cost = data.get("max_opsec_cost")
        return cls(
            name=data.get("name", "default"),
            blocked_modules=data.get("blocked_modules", []),
            blocked_techniques=data.get("blocked_techniques", []),
            max_opsec_cost=float("inf") if max_cost is None else float(max_cost),
            max_detection_risk=data.get("max_detection_risk", 100.0),
            require_cleanup=data.get("require_cleanup", False),
            max_hops=data.get("max_hops", 10),
            allowed_hosts=data.get("allowed_hosts", []),
            scoring_preset=data.get("scoring_preset", "balanced"),
        )


# Predefined OPSEC profiles.
PROFILE_QUIET = OpsecProfile(
    name="quiet",
    max_opsec_cost=15.0,
    max_detection_risk=40.0,
    require_cleanup=True,
    max_hops=5,
    scoring_preset="stealth_first",
)

PROFILE_NORMAL = OpsecProfile(
    name="normal",
    max_opsec_cost=50.0,
    max_detection_risk=70.0,
    require_cleanup=False,
    max_hops=8,
    scoring_preset="balanced",
)

PROFILE_AGGRESSIVE = OpsecProfile(
    name="aggressive",
    max_opsec_cost=float("inf"),
    max_detection_risk=100.0,
    require_cleanup=False,
    max_hops=10,
    scoring_preset="speed_first",
)


# ---------------------------------------------------------------------------
# Recommendation result
# ---------------------------------------------------------------------------


@dataclass
class Recommendation:
    """A single path recommendation with full context.

    Attributes:
        scored_path:      The scored path object.
        rank:             1-based rank among returned recommendations.
        explanation:      Human-readable multi-line explanation.
        opsec_notes:      List of OPSEC advisory notes for this path.
        step_details:     Per-step detail list for the ``explain_path`` view.
        filtered_reason:  If the path was filtered out, the reason why.
    """

    scored_path: ScoredPath
    rank: int = 0
    explanation: str = ""
    opsec_notes: list[str] = field(default_factory=list)
    step_details: list[dict[str, Any]] = field(default_factory=list)
    filtered_reason: str = ""

    @property
    def is_recommended(self) -> bool:
        """Whether this path is actively recommended (not filtered)."""
        return not self.filtered_reason

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "rank": self.rank,
            "explanation": self.explanation,
            "opsec_notes": self.opsec_notes,
            "step_details": self.step_details,
            "scored_path": self.scored_path.to_dict(),
            "filtered_reason": self.filtered_reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Recommendation:
        """Reconstruct from a dictionary."""
        return cls(
            scored_path=ScoredPath.from_dict(data.get("scored_path", {})),
            rank=data.get("rank", 0),
            explanation=data.get("explanation", ""),
            opsec_notes=data.get("opsec_notes", []),
            step_details=data.get("step_details", []),
            filtered_reason=data.get("filtered_reason", ""),
        )


# ---------------------------------------------------------------------------
# Path comparison result
# ---------------------------------------------------------------------------


@dataclass
class PathComparison:
    """Side-by-side comparison of two attack paths.

    Attributes:
        path_a:        First path's scored representation.
        path_b:        Second path's scored representation.
        summary:       Human-readable comparison summary.
        winner:        Which path is preferred -- ``"A"``, ``"B"``, or ``"TIE"``.
        dimension_wins: Per-dimension winner mapping.
        table_rows:    Rows suitable for rendering as a Rich table.
    """

    path_a: ScoredPath
    path_b: ScoredPath
    summary: str = ""
    winner: str = "TIE"
    dimension_wins: dict[str, str] = field(default_factory=dict)
    table_rows: list[list[str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "summary": self.summary,
            "winner": self.winner,
            "dimension_wins": self.dimension_wins,
            "table_rows": self.table_rows,
            "path_a": self.path_a.to_dict(),
            "path_b": self.path_b.to_dict(),
        }


# ---------------------------------------------------------------------------
# PathRecommender
# ---------------------------------------------------------------------------


class PathRecommender:
    """Intelligent path recommendation engine.

    Orchestrates :class:`PathComputer` and :class:`PathScorer` to
    compute, filter, score, rank, and explain privilege escalation
    paths through an attack graph.

    Example::

        recommender = PathRecommender()
        results = recommender.recommend(
            graph, source_id, target_id,
            profile="quiet",
            top_n=3,
        )
        for rec in results:
            print(rec.explanation)

        # Detailed step-by-step for the top recommendation:
        detail = recommender.explain_path(results[0].scored_path.path)
        print(detail)

        # Side-by-side comparison:
        comp = recommender.compare_paths(
            results[0].scored_path.path,
            results[1].scored_path.path,
        )
        print(comp.summary)
    """

    # Predefined profile name mapping.
    _PROFILES: dict[str, OpsecProfile] = {
        "quiet": PROFILE_QUIET,
        "normal": PROFILE_NORMAL,
        "aggressive": PROFILE_AGGRESSIVE,
    }

    def __init__(
        self,
        *,
        defense_posture: dict[str, Any] | None = None,
    ) -> None:
        """Initialise the recommender.

        Args:
            defense_posture: Optional defence posture dictionary to pass
                             through to the scorer for detection risk
                             calibration.
        """
        self.defense_posture: dict[str, Any] = defense_posture or {}
        self._computer = PathComputer()

    # -- Public API ----------------------------------------------------------

    def recommend(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
        *,
        profile: str | OpsecProfile = "normal",
        top_n: int = 5,
        defense_posture: dict[str, Any] | None = None,
    ) -> list[Recommendation]:
        """Compute, score, filter, rank, and explain paths.

        This is the primary entry point.  It performs the full pipeline:

        1. Enumerate all viable paths (DFS with cycle avoidance).
        2. Filter paths against the OPSEC profile constraints.
        3. Score and rank remaining paths.
        4. Generate explanations and OPSEC notes for the top-N paths.

        Args:
            graph:            The attack graph to search.
            source_id:        Starting node identifier.
            target_id:        Goal node identifier.
            profile:          OPSEC profile name (``"quiet"``, ``"normal"``,
                              ``"aggressive"``) or an :class:`OpsecProfile`
                              instance.
            top_n:            Maximum number of recommendations to return.
            defense_posture:  Optional override for defence posture data.

        Returns:
            A list of :class:`Recommendation` objects sorted by score
            (best first).  May be empty if no paths satisfy the
            constraints.

        Raises:
            ValueError: If *source_id* or *target_id* is not in the graph,
                        or if the profile name is unknown.
        """
        # Resolve profile.
        opsec_profile = self._resolve_profile(profile)
        posture = defense_posture or self.defense_posture

        # Resolve scoring weights from profile preset.
        weights = self._resolve_weights(opsec_profile.scoring_preset)

        # Step 1: enumerate all paths.
        all_paths = self._computer.find_all_paths(
            graph, source_id, target_id,
            max_depth=opsec_profile.max_hops,
        )

        if not all_paths:
            logger.info("No paths found from %s to %s", source_id, target_id)
            return []

        logger.info("Enumerated %d candidate paths", len(all_paths))

        # Step 2: filter against profile constraints.
        filtered_paths, filter_reasons = self._filter_paths(
            all_paths, opsec_profile, graph,
        )

        if not filtered_paths:
            logger.info(
                "All %d paths were filtered out by OPSEC profile %r",
                len(all_paths), opsec_profile.name,
            )
            return []

        logger.info(
            "%d paths passed filtering (%d filtered out)",
            len(filtered_paths), len(all_paths) - len(filtered_paths),
        )

        # Step 3: score and rank.
        scorer = PathScorer(weights=weights, defense_posture=posture)
        ranked = scorer.rank_paths(filtered_paths, top_n=top_n)

        # Step 4: build recommendations.
        recommendations: list[Recommendation] = []
        for scored_path in ranked:
            rec = self._build_recommendation(scored_path, opsec_profile, graph)
            recommendations.append(rec)

        return recommendations

    def explain_path(
        self,
        path: AttackPath,
        *,
        graph: AttackGraph | None = None,
    ) -> str:
        """Generate a detailed step-by-step explanation of an attack path.

        Each step includes the module name, privilege transition, success
        probability, OPSEC cost, speed estimate, prerequisites, MITRE
        techniques, and OPSEC advisory notes.

        Args:
            path:  The attack path to explain.
            graph: Optional graph for additional context (node display names).

        Returns:
            A multi-line string suitable for terminal display.
        """
        if not path.edges:
            return "Empty path -- no steps to explain."

        lines: list[str] = []
        sep = "=" * 70
        lines.append(sep)
        lines.append(f"  Attack Path Detail: {path.hop_count} step(s)")
        lines.append(f"  Cumulative probability: {path.cumulative_prob:.1%}")
        lines.append(f"  Total OPSEC cost: {path.total_opsec_cost:.1f}")
        lines.append(f"  Estimated time: {path.total_time:.0f}s")
        lines.append(sep)

        for i, edge in enumerate(path.edges, 1):
            lines.append("")
            lines.append(f"  Step {i}: {edge.module_name}")
            lines.append(f"  {'-' * 60}")

            # Source and target.
            src_label = edge.source_node_id
            tgt_label = edge.target_node_id
            if graph:
                src_node = graph.get_node(edge.source_node_id)
                tgt_node = graph.get_node(edge.target_node_id)
                if src_node:
                    src_label = src_node.display_name
                if tgt_node:
                    tgt_label = tgt_node.display_name

            lines.append(f"    From:           {src_label}")
            lines.append(f"    To:             {tgt_label}")
            lines.append(
                f"    Privilege:      {edge.source_privilege.name} -> "
                f"{edge.target_privilege.name}"
            )
            lines.append(f"    Probability:    {edge.success_probability:.0%}")
            lines.append(f"    OPSEC cost:     {edge.opsec_cost:.1f}")
            lines.append(f"    Speed estimate: {edge.speed_estimate:.0f}s")
            lines.append(f"    Reliability:    {edge.reliability}")
            lines.append(f"    Status:         {edge.status.value}")

            if edge.prerequisites:
                lines.append(
                    f"    Prerequisites:  {', '.join(edge.prerequisites)}"
                )
            else:
                lines.append("    Prerequisites:  None")

            if edge.mitre_techniques:
                lines.append(
                    f"    MITRE ATT&CK:   {', '.join(edge.mitre_techniques)}"
                )

            # OPSEC notes.
            notes = self._generate_edge_opsec_notes(edge)
            if notes:
                lines.append("    OPSEC notes:")
                for note in notes:
                    lines.append(f"      - {note}")

        lines.append("")
        lines.append(sep)
        return "\n".join(lines)

    def compare_paths(
        self,
        path_a: AttackPath,
        path_b: AttackPath,
        *,
        weights: ScoringWeights | None = None,
    ) -> PathComparison:
        """Generate a side-by-side comparison of two attack paths.

        Args:
            path_a:  First path.
            path_b:  Second path.
            weights: Optional scoring weights override.

        Returns:
            A :class:`PathComparison` with summary and tabular data.
        """
        scorer = PathScorer(
            weights=weights or BALANCED,
            defense_posture=self.defense_posture,
        )
        scored_a = scorer.score_path(path_a)
        scored_b = scorer.score_path(path_b)

        # Per-dimension comparison.
        dims: dict[str, tuple[float, float]] = {
            "Reliability": (scored_a.reliability_score, scored_b.reliability_score),
            "OPSEC Safety": (scored_a.opsec_score, scored_b.opsec_score),
            "Speed": (scored_a.speed_score, scored_b.speed_score),
            "Detection Risk": (scored_a.detection_score, scored_b.detection_score),
            "Overall": (scored_a.overall_score, scored_b.overall_score),
        }

        dimension_wins: dict[str, str] = {}
        table_rows: list[list[str]] = []
        a_wins = 0
        b_wins = 0

        for dim, (va, vb) in dims.items():
            if va > vb + 0.5:
                winner = "A"
                a_wins += 1
            elif vb > va + 0.5:
                winner = "B"
                b_wins += 1
            else:
                winner = "TIE"
            dimension_wins[dim] = winner
            table_rows.append([dim, f"{va:.1f}", f"{vb:.1f}", winner])

        # Additional comparison rows.
        table_rows.append([
            "Hops", str(path_a.hop_count), str(path_b.hop_count),
            "A" if path_a.hop_count < path_b.hop_count else (
                "B" if path_b.hop_count < path_a.hop_count else "TIE"
            ),
        ])
        table_rows.append([
            "Cum. Probability",
            f"{path_a.cumulative_prob:.1%}",
            f"{path_b.cumulative_prob:.1%}",
            "A" if path_a.cumulative_prob > path_b.cumulative_prob else (
                "B" if path_b.cumulative_prob > path_a.cumulative_prob else "TIE"
            ),
        ])
        table_rows.append([
            "Est. Time",
            f"{path_a.total_time:.0f}s",
            f"{path_b.total_time:.0f}s",
            "A" if path_a.total_time < path_b.total_time else (
                "B" if path_b.total_time < path_a.total_time else "TIE"
            ),
        ])

        overall_winner = (
            "A" if a_wins > b_wins
            else "B" if b_wins > a_wins
            else "TIE"
        )

        # Summary text.
        modules_a = " -> ".join(e.module_name for e in path_a.edges)
        modules_b = " -> ".join(e.module_name for e in path_b.edges)
        summary_lines = [
            "Path Comparison",
            "=" * 60,
            f"  Path A: {modules_a}",
            f"  Path B: {modules_b}",
            "",
            f"  Overall winner: Path {overall_winner}",
            f"  Dimension wins:  A={a_wins}, B={b_wins}, Ties={len(dims) - a_wins - b_wins}",
            "",
        ]

        if overall_winner == "A":
            summary_lines.append(
                f"  Path A scores {scored_a.overall_score:.1f} vs "
                f"Path B at {scored_b.overall_score:.1f}."
            )
        elif overall_winner == "B":
            summary_lines.append(
                f"  Path B scores {scored_b.overall_score:.1f} vs "
                f"Path A at {scored_a.overall_score:.1f}."
            )
        else:
            summary_lines.append(
                f"  Paths are closely matched: "
                f"A={scored_a.overall_score:.1f}, B={scored_b.overall_score:.1f}."
            )

        return PathComparison(
            path_a=scored_a,
            path_b=scored_b,
            summary="\n".join(summary_lines),
            winner=overall_winner,
            dimension_wins=dimension_wins,
            table_rows=table_rows,
        )

    def format_comparison_table(self, comparison: PathComparison) -> str:
        """Format a path comparison as an ASCII table for terminal display.

        The output is compatible with Rich's ``print()`` when wrapped in
        ``rich.text.Text`` or simply printed to stdout.

        Args:
            comparison: A :class:`PathComparison` result.

        Returns:
            A formatted multi-line string.
        """
        header = f"{'Dimension':<20} {'Path A':>10} {'Path B':>10} {'Winner':>8}"
        sep = "-" * len(header)
        lines = [comparison.summary, "", header, sep]

        for row in comparison.table_rows:
            dim, va, vb, winner = row
            lines.append(f"{dim:<20} {va:>10} {vb:>10} {winner:>8}")

        lines.append(sep)
        return "\n".join(lines)

    # -- Internal: profile resolution ----------------------------------------

    def _resolve_profile(
        self, profile: str | OpsecProfile,
    ) -> OpsecProfile:
        """Resolve a profile name or instance to an :class:`OpsecProfile`."""
        if isinstance(profile, OpsecProfile):
            return profile
        name = profile.strip().lower()
        if name in self._PROFILES:
            return self._PROFILES[name]
        raise ValueError(
            f"Unknown OPSEC profile {profile!r}.  "
            f"Available: {', '.join(sorted(self._PROFILES))}"
        )

    @staticmethod
    def _resolve_weights(preset_name: str) -> ScoringWeights:
        """Resolve a scoring preset name to a :class:`ScoringWeights` instance."""
        try:
            return PathScorer.get_preset(preset_name)
        except ValueError:
            logger.warning(
                "Unknown scoring preset %r, falling back to BALANCED",
                preset_name,
            )
            return BALANCED

    # -- Internal: path filtering --------------------------------------------

    def _filter_paths(
        self,
        paths: list[AttackPath],
        profile: OpsecProfile,
        graph: AttackGraph,
    ) -> tuple[list[AttackPath], dict[str, str]]:
        """Filter paths against OPSEC profile constraints.

        Returns:
            A tuple of (passing paths, filtered-out reasons keyed by path_id).
        """
        passing: list[AttackPath] = []
        reasons: dict[str, str] = {}

        blocked_modules = set(profile.blocked_modules)
        blocked_techniques = set(profile.blocked_techniques)
        allowed_hosts = set(h.upper() for h in profile.allowed_hosts)

        for path in paths:
            reason = self._check_path_constraints(
                path, profile, blocked_modules, blocked_techniques,
                allowed_hosts, graph,
            )
            if reason:
                reasons[path.path_id] = reason
            else:
                passing.append(path)

        return passing, reasons

    def _check_path_constraints(
        self,
        path: AttackPath,
        profile: OpsecProfile,
        blocked_modules: set[str],
        blocked_techniques: set[str],
        allowed_hosts: set[str],
        graph: AttackGraph,
    ) -> str:
        """Check a single path against all constraints.

        Returns an empty string if the path passes, or a reason string
        if it is filtered out.
        """
        # Hop count.
        if path.hop_count > profile.max_hops:
            return f"Exceeds max hops: {path.hop_count} > {profile.max_hops}"

        # Total OPSEC cost.
        if path.total_opsec_cost > profile.max_opsec_cost:
            return (
                f"Exceeds max OPSEC cost: "
                f"{path.total_opsec_cost:.1f} > {profile.max_opsec_cost:.1f}"
            )

        for edge in path.edges:
            # Blocked modules.
            if edge.module_name in blocked_modules:
                return f"Uses blocked module: {edge.module_name}"

            # Blocked techniques.
            for tech in edge.mitre_techniques:
                if tech in blocked_techniques:
                    return f"Uses blocked technique: {tech} (module: {edge.module_name})"

            # Host allowlist.
            if allowed_hosts:
                tgt_node = graph.get_node(edge.target_node_id)
                if tgt_node and tgt_node.host.upper() not in allowed_hosts:
                    return f"Targets disallowed host: {tgt_node.host}"

            # Cleanup requirement.
            if profile.require_cleanup:
                has_cleanup = edge.metadata.get("cleanup_supported", False)
                if not has_cleanup:
                    return (
                        f"Module {edge.module_name} does not support cleanup "
                        f"(required by profile)"
                    )

        return ""

    # -- Internal: recommendation building -----------------------------------

    def _build_recommendation(
        self,
        scored_path: ScoredPath,
        profile: OpsecProfile,
        graph: AttackGraph,
    ) -> Recommendation:
        """Build a full :class:`Recommendation` from a scored path."""
        opsec_notes = self._generate_path_opsec_notes(scored_path.path, profile)
        step_details = self._build_step_details(scored_path, graph)

        explanation = self._build_recommendation_explanation(
            scored_path, opsec_notes,
        )

        return Recommendation(
            scored_path=scored_path,
            rank=scored_path.rank,
            explanation=explanation,
            opsec_notes=opsec_notes,
            step_details=step_details,
        )

    def _build_recommendation_explanation(
        self,
        scored_path: ScoredPath,
        opsec_notes: list[str],
    ) -> str:
        """Build a human-readable explanation for a recommendation."""
        path = scored_path.path
        modules = " -> ".join(e.module_name for e in path.edges)

        lines = [
            f"Rank #{scored_path.rank}: Score {scored_path.overall_score:.1f}/100",
            f"  Path: {modules}",
            f"  Steps: {path.hop_count} | "
            f"Probability: {path.cumulative_prob:.1%} | "
            f"OPSEC cost: {path.total_opsec_cost:.1f} | "
            f"Time: {path.total_time:.0f}s",
            "",
            f"  Reliability:  {scored_path.reliability_score:.1f}/100",
            f"  OPSEC:        {scored_path.opsec_score:.1f}/100",
            f"  Speed:        {scored_path.speed_score:.1f}/100",
            f"  Detection:    {scored_path.detection_score:.1f}/100",
        ]

        if opsec_notes:
            lines.append("")
            lines.append("  OPSEC Notes:")
            for note in opsec_notes:
                lines.append(f"    - {note}")

        return "\n".join(lines)

    def _build_step_details(
        self,
        scored_path: ScoredPath,
        graph: AttackGraph,
    ) -> list[dict[str, Any]]:
        """Build per-step detail dicts for the recommendation."""
        details: list[dict[str, Any]] = []
        for i, edge in enumerate(scored_path.path.edges):
            src_label = edge.source_node_id
            tgt_label = edge.target_node_id
            src_node = graph.get_node(edge.source_node_id)
            tgt_node = graph.get_node(edge.target_node_id)
            if src_node:
                src_label = src_node.display_name
            if tgt_node:
                tgt_label = tgt_node.display_name

            edge_score = (
                scored_path.edge_scores[i]
                if i < len(scored_path.edge_scores)
                else {}
            )

            details.append({
                "step": i + 1,
                "module": edge.module_name,
                "from": src_label,
                "to": tgt_label,
                "privilege_from": edge.source_privilege.name,
                "privilege_to": edge.target_privilege.name,
                "probability": edge.success_probability,
                "opsec_cost": edge.opsec_cost,
                "speed_estimate": edge.speed_estimate,
                "reliability": edge.reliability,
                "prerequisites": edge.prerequisites,
                "mitre_techniques": edge.mitre_techniques,
                "edge_score": edge_score,
                "opsec_notes": self._generate_edge_opsec_notes(edge),
            })

        return details

    # -- Internal: OPSEC note generation -------------------------------------

    def _generate_path_opsec_notes(
        self,
        path: AttackPath,
        profile: OpsecProfile,
    ) -> list[str]:
        """Generate OPSEC advisory notes for an entire path."""
        notes: list[str] = []

        # High cumulative OPSEC cost warning.
        if path.total_opsec_cost > 20.0:
            notes.append(
                f"High cumulative OPSEC cost ({path.total_opsec_cost:.1f}). "
                "Consider stealthier alternatives if available."
            )

        # Low probability warning.
        if path.cumulative_prob < 0.1:
            notes.append(
                f"Low cumulative success probability ({path.cumulative_prob:.1%}). "
                "Multiple steps may fail."
            )

        # Many hops warning.
        if path.hop_count > 4:
            notes.append(
                f"Path requires {path.hop_count} steps. "
                "Each step increases the detection window."
            )

        # Check for loud modules.
        for edge in path.edges:
            if edge.opsec_cost >= 10.0:
                notes.append(
                    f"Module {edge.module_name} has high OPSEC cost "
                    f"({edge.opsec_cost:.1f}). Consider timing and cleanup."
                )

        # Cross-host movement advisory.
        hosts = set()
        for edge in path.edges:
            hosts.add(edge.source_node_id.split("::")[0])
            hosts.add(edge.target_node_id.split("::")[0])
        if len(hosts) > 1:
            notes.append(
                f"Path spans {len(hosts)} hosts. "
                "Lateral movement generates additional network telemetry."
            )

        return notes

    @staticmethod
    def _generate_edge_opsec_notes(edge: EscalationEdge) -> list[str]:
        """Generate OPSEC notes for a single edge."""
        notes: list[str] = []

        if edge.opsec_cost >= 10.0:
            notes.append("HIGH noise level -- likely to trigger alerts on monitored systems.")
        elif edge.opsec_cost >= 6.0:
            notes.append("MEDIUM noise level -- may trigger alerts with active EDR.")
        elif edge.opsec_cost >= 3.0:
            notes.append("LOW noise level -- generally safe with basic AV.")

        if edge.status == EdgeStatus.FAILED:
            notes.append(
                f"Previously FAILED (probability reduced to {edge.success_probability:.0%})."
            )

        artifacts = edge.metadata.get("opsec_artifacts", [])
        if "disk_write" in artifacts or "file_drop" in artifacts or "file_create" in artifacts:
            notes.append("Creates files on disk -- may leave forensic artifacts.")
        if "process_creation" in artifacts or "child_process" in artifacts:
            notes.append("Spawns child processes -- visible to process monitoring.")
        if "registry_mod" in artifacts or "registry_write" in artifacts:
            notes.append("Modifies registry -- may trigger Sysmon events 12/13.")

        for tech in edge.mitre_techniques:
            if tech in ("T1003", "T1003.001"):
                notes.append(
                    "LSASS access is heavily monitored by EDR products. "
                    "Consider credential harvesting alternatives."
                )
                break

        return notes
