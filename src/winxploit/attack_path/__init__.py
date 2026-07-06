"""
winxploit.attack_path - Attack Path Intelligence Layer
======================================================

Phase 5 intelligence layer that computes optimal privilege escalation
paths by combining Phase 2 reconnaissance data with Phase 3 escalation
module metadata into a directed attack graph and applying graph algorithms
to find, score, rank, and visualise the best paths.

Key components:

* :class:`AttackGraphBuilder` -- Constructs an :class:`AttackGraph` from
  recon data and available module metadata.

* :class:`PathComputer` -- Enumerates all viable paths and finds shortest,
  optimal, stealth, and fastest paths using BFS, Dijkstra, and DFS.

* :class:`PathScorer` -- Multi-dimensional scoring of paths across
  reliability, OPSEC cost, speed, and detection risk dimensions.

* :class:`PathRecommender` -- Orchestrates computation, scoring, filtering,
  and explanation to produce actionable recommendations.

* :class:`GraphVisualizer` -- Renders graphs and paths as ASCII art,
  summary tables, step-by-step detail views, and HTML exports.

Usage::

    from winxploit.attack_path import (
        AttackGraphBuilder, PathComputer, PathScorer, PathRecommender,
        GraphVisualizer,
    )

    builder = AttackGraphBuilder()
    graph = builder.build_from_recon(recon_data, available_modules)

    recommender = PathRecommender()
    results = recommender.recommend(graph, source_id, target_id, profile="quiet")

    viz = GraphVisualizer()
    print(viz.render_ascii(graph, highlight_path=results[0].scored_path.path))

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.attack_path.graph_builder import (
    AttackGraph,
    AttackGraphBuilder,
    EdgeStatus,
    EscalationEdge,
    IntegrityLevel,
    PrivilegeLevel,
    PrivilegeNode,
)
from winxploit.attack_path.path_computer import (
    AttackPath,
    PathComputer,
    PathValidationResult,
)
from winxploit.attack_path.path_recommender import (
    PROFILE_AGGRESSIVE,
    PROFILE_NORMAL,
    PROFILE_QUIET,
    OpsecProfile,
    PathComparison,
    PathRecommender,
    Recommendation,
)
from winxploit.attack_path.path_scorer import (
    BALANCED,
    RELIABILITY_FIRST,
    SPEED_FIRST,
    STEALTH_FIRST,
    PathScorer,
    ScoredPath,
    ScoringWeights,
)
from winxploit.attack_path.visualizer import GraphVisualizer

__all__: list[str] = [
    # Graph builder
    "AttackGraph",
    "AttackGraphBuilder",
    "EdgeStatus",
    "EscalationEdge",
    "IntegrityLevel",
    "PrivilegeLevel",
    "PrivilegeNode",
    # Path computation
    "AttackPath",
    "PathComputer",
    "PathValidationResult",
    # Path scoring
    "PathScorer",
    "ScoredPath",
    "ScoringWeights",
    "BALANCED",
    "STEALTH_FIRST",
    "SPEED_FIRST",
    "RELIABILITY_FIRST",
    # Path recommendation
    "PathRecommender",
    "Recommendation",
    "PathComparison",
    "OpsecProfile",
    "PROFILE_QUIET",
    "PROFILE_NORMAL",
    "PROFILE_AGGRESSIVE",
    # Visualization
    "GraphVisualizer",
]
