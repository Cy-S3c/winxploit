"""
winxploit.attack_path.path_computer - Attack Path Computation Engine
====================================================================

Computes viable privilege escalation paths through an :class:`AttackGraph`
using a variety of graph-traversal algorithms: cycle-safe DFS for
exhaustive enumeration, BFS for shortest-hop, and Dijkstra for
weighted-optimal paths.

Every returned path is wrapped in an :class:`AttackPath` dataclass that
carries the ordered sequence of edges together with aggregate metrics
(total OPSEC cost, cumulative probability, estimated time).

Usage::

    from winxploit.attack_path.path_computer import PathComputer
    from winxploit.attack_path.graph_builder import AttackGraph

    computer = PathComputer()
    all_paths = computer.find_all_paths(graph, source_id, target_id)
    fastest  = computer.find_fastest_path(graph, source_id, target_id)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from winxploit.attack_path.graph_builder import (
    AttackGraph,
    EdgeStatus,
    EscalationEdge,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# AttackPath dataclass
# ---------------------------------------------------------------------------


@dataclass
class AttackPath:
    """An ordered sequence of escalation edges from a source to a target node.

    Attributes:
        path_id:          Unique identifier for this path.
        edges:            Ordered list of :class:`EscalationEdge` objects.
        source_node_id:   Starting node identifier.
        target_node_id:   Goal node identifier.
        total_opsec_cost: Sum of OPSEC costs across all edges.
        total_time:       Sum of speed estimates (seconds) across all edges.
        cumulative_prob:  Product of success probabilities across all edges.
        total_score:      Composite score assigned by the scorer (default 0).
        is_valid:         Whether all edge prerequisites are satisfied.
        metadata:         Arbitrary additional metadata.
    """

    path_id: str = ""
    edges: list[EscalationEdge] = field(default_factory=list)
    source_node_id: str = ""
    target_node_id: str = ""
    total_opsec_cost: float = 0.0
    total_time: float = 0.0
    cumulative_prob: float = 0.0
    total_score: float = 0.0
    is_valid: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.edges and not self.source_node_id:
            self.source_node_id = self.edges[0].source_node_id
        if self.edges and not self.target_node_id:
            self.target_node_id = self.edges[-1].target_node_id
        if not self.path_id and self.edges:
            self.path_id = "->".join(e.module_name for e in self.edges)
        self._recompute_aggregates()

    def _recompute_aggregates(self) -> None:
        """Recompute aggregate metrics from the current edge list."""
        if not self.edges:
            return
        self.total_opsec_cost = sum(e.opsec_cost for e in self.edges)
        self.total_time = sum(e.speed_estimate for e in self.edges)
        prob = 1.0
        for e in self.edges:
            prob *= e.success_probability
        self.cumulative_prob = round(prob, 6)

    # -- Properties ----------------------------------------------------------

    @property
    def hop_count(self) -> int:
        """Number of escalation steps in this path."""
        return len(self.edges)

    @property
    def module_names(self) -> list[str]:
        """Ordered list of module names used in this path."""
        return [e.module_name for e in self.edges]

    @property
    def display_summary(self) -> str:
        """One-line summary suitable for terminal display."""
        modules = " -> ".join(self.module_names)
        return (
            f"[{self.hop_count} hops] {modules}  "
            f"(prob={self.cumulative_prob:.1%}, "
            f"opsec={self.total_opsec_cost:.1f}, "
            f"time={self.total_time:.0f}s)"
        )

    # -- Serialisation -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "path_id": self.path_id,
            "edges": [e.to_dict() for e in self.edges],
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "total_opsec_cost": self.total_opsec_cost,
            "total_time": self.total_time,
            "cumulative_prob": self.cumulative_prob,
            "total_score": self.total_score,
            "is_valid": self.is_valid,
            "hop_count": self.hop_count,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackPath:
        """Reconstruct an :class:`AttackPath` from a dictionary."""
        return cls(
            path_id=data.get("path_id", ""),
            edges=[EscalationEdge.from_dict(e) for e in data.get("edges", [])],
            source_node_id=data.get("source_node_id", ""),
            target_node_id=data.get("target_node_id", ""),
            total_score=data.get("total_score", 0.0),
            is_valid=data.get("is_valid", True),
            metadata=data.get("metadata", {}),
        )

    def __repr__(self) -> str:
        return (
            f"<AttackPath hops={self.hop_count} "
            f"prob={self.cumulative_prob:.1%} "
            f"opsec={self.total_opsec_cost:.1f}>"
        )

    def __len__(self) -> int:
        return self.hop_count


# ---------------------------------------------------------------------------
# PathComputer
# ---------------------------------------------------------------------------


class PathComputer:
    """Computes attack paths through an :class:`AttackGraph`.

    Provides multiple traversal strategies:

    - **find_all_paths**: Exhaustive cycle-safe DFS enumeration.
    - **find_shortest_path**: Minimum-hop BFS.
    - **find_optimal_path**: Dijkstra with user-defined weight function.
    - **find_stealth_path**: Lowest cumulative OPSEC cost.
    - **find_fastest_path**: Lowest cumulative time estimate.

    All methods respect edge statuses: only :attr:`EdgeStatus.AVAILABLE`
    and :attr:`EdgeStatus.SUCCEEDED` edges are traversed by default.

    Example::

        computer = PathComputer()
        paths = computer.find_all_paths(graph, source_id, target_id)
        for p in paths:
            print(p.display_summary)
    """

    # Edge statuses that are considered traversable.
    TRAVERSABLE_STATUSES: frozenset[EdgeStatus] = frozenset({
        EdgeStatus.AVAILABLE,
        EdgeStatus.SUCCEEDED,
    })

    def __init__(
        self,
        *,
        traversable_statuses: frozenset[EdgeStatus] | None = None,
    ) -> None:
        """Initialise the path computer.

        Args:
            traversable_statuses: Override the set of edge statuses that
                are considered traversable.  Defaults to AVAILABLE and
                SUCCEEDED.
        """
        if traversable_statuses is not None:
            self.TRAVERSABLE_STATUSES = traversable_statuses

    # -- Public API ----------------------------------------------------------

    def find_all_paths(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
        *,
        max_depth: int = 10,
    ) -> list[AttackPath]:
        """Find all viable paths from *source* to *target* using cycle-safe DFS.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.
            max_depth: Maximum number of hops to explore (default 10).

        Returns:
            A list of :class:`AttackPath` objects, unordered.

        Raises:
            ValueError: If *source_id* or *target_id* is not in the graph.
        """
        self._validate_endpoints(graph, source_id, target_id)
        results: list[AttackPath] = []
        visited: set[str] = set()

        self._dfs_all_paths(
            graph, source_id, target_id, max_depth,
            visited, [], results,
        )

        logger.info(
            "Found %d path(s) from %s to %s (max_depth=%d)",
            len(results), source_id, target_id, max_depth,
        )
        return results

    def find_shortest_path(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
    ) -> AttackPath | None:
        """Find the minimum-hop path using BFS.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.

        Returns:
            An :class:`AttackPath`, or ``None`` if no path exists.

        Raises:
            ValueError: If *source_id* or *target_id* is not in the graph.
        """
        self._validate_endpoints(graph, source_id, target_id)

        # BFS on the filtered subgraph.
        parent: dict[str, tuple[str, EscalationEdge]] = {}
        queue: deque[str] = deque([source_id])
        visited: set[str] = {source_id}

        while queue:
            current = queue.popleft()
            if current == target_id:
                break

            for edge in self._get_traversable_edges(graph, current):
                neighbour = edge.target_node_id
                if neighbour not in visited:
                    visited.add(neighbour)
                    parent[neighbour] = (current, edge)
                    queue.append(neighbour)

        if target_id not in parent and source_id != target_id:
            logger.debug("No shortest path from %s to %s", source_id, target_id)
            return None

        # Reconstruct the path.
        edges: list[EscalationEdge] = []
        node = target_id
        while node != source_id:
            prev_node, edge = parent[node]
            edges.append(edge)
            node = prev_node
        edges.reverse()

        path = AttackPath(edges=edges)
        path.is_valid = self._validate_path(graph, path)
        return path

    def find_optimal_path(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
        *,
        weights: dict[str, float] | None = None,
    ) -> AttackPath | None:
        """Find the best-scored path using Dijkstra with custom weights.

        The weight of each edge is computed as::

            w = (reliability_w * (1 - success_probability))
              + (opsec_w * opsec_cost / 15.0)
              + (speed_w * speed_estimate / 120.0)

        Lower total weight is better.  Default weights give equal
        importance to reliability, OPSEC, and speed.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.
            weights:   Optional dict with keys ``"reliability"``,
                       ``"opsec"``, ``"speed"``.  Defaults to 1.0 each.

        Returns:
            An :class:`AttackPath`, or ``None`` if no path exists.

        Raises:
            ValueError: If *source_id* or *target_id* is not in the graph.
        """
        self._validate_endpoints(graph, source_id, target_id)

        w = weights or {}
        rel_w = w.get("reliability", 1.0)
        ops_w = w.get("opsec", 1.0)
        spd_w = w.get("speed", 1.0)

        # Build a weighted subgraph for Dijkstra.
        weighted = nx.DiGraph()
        for node_id in graph.nodes:
            weighted.add_node(node_id)

        for edge in graph.edges.values():
            if edge.status not in self.TRAVERSABLE_STATUSES:
                continue
            cost = self._compute_edge_weight(edge, rel_w, ops_w, spd_w)
            # NetworkX stores the lightest weight if multiple edges exist.
            if (
                not weighted.has_edge(edge.source_node_id, edge.target_node_id)
                or cost < weighted[edge.source_node_id][edge.target_node_id].get("weight", float("inf"))
            ):
                weighted.add_edge(
                    edge.source_node_id,
                    edge.target_node_id,
                    weight=cost,
                    edge_data=edge,
                )

        try:
            nx_path = nx.dijkstra_path(weighted, source_id, target_id, weight="weight")
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            logger.debug("No optimal path from %s to %s", source_id, target_id)
            return None

        # Collect the edges along the Dijkstra path.
        edges: list[EscalationEdge] = []
        for i in range(len(nx_path) - 1):
            u, v = nx_path[i], nx_path[i + 1]
            edge_data = weighted[u][v].get("edge_data")
            if edge_data is not None:
                edges.append(edge_data)

        path = AttackPath(edges=edges)
        path.is_valid = self._validate_path(graph, path)
        return path

    def find_stealth_path(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
    ) -> AttackPath | None:
        """Find the path with the lowest cumulative OPSEC cost.

        Equivalent to :meth:`find_optimal_path` with heavy OPSEC weighting
        and minimal reliability / speed consideration.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.

        Returns:
            An :class:`AttackPath`, or ``None`` if no path exists.
        """
        return self.find_optimal_path(
            graph, source_id, target_id,
            weights={"reliability": 0.1, "opsec": 5.0, "speed": 0.1},
        )

    def find_fastest_path(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
    ) -> AttackPath | None:
        """Find the path with the lowest cumulative time estimate.

        Equivalent to :meth:`find_optimal_path` with heavy speed weighting
        and minimal reliability / OPSEC consideration.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.

        Returns:
            An :class:`AttackPath`, or ``None`` if no path exists.
        """
        return self.find_optimal_path(
            graph, source_id, target_id,
            weights={"reliability": 0.1, "opsec": 0.1, "speed": 5.0},
        )

    def find_most_reliable_path(
        self,
        graph: AttackGraph,
        source_id: str,
        target_id: str,
    ) -> AttackPath | None:
        """Find the path with the highest cumulative success probability.

        Equivalent to :meth:`find_optimal_path` with heavy reliability
        weighting.

        Args:
            graph:     The attack graph to traverse.
            source_id: Starting node identifier.
            target_id: Goal node identifier.

        Returns:
            An :class:`AttackPath`, or ``None`` if no path exists.
        """
        return self.find_optimal_path(
            graph, source_id, target_id,
            weights={"reliability": 5.0, "opsec": 0.1, "speed": 0.1},
        )

    # -- Cycle detection -----------------------------------------------------

    def detect_cycles(self, graph: AttackGraph) -> list[list[str]]:
        """Detect all simple cycles in the graph.

        Returns:
            A list of cycles, where each cycle is a list of node IDs.
        """
        return list(nx.simple_cycles(graph.graph))

    def has_cycles(self, graph: AttackGraph) -> bool:
        """Check whether the graph contains any directed cycles.

        Returns:
            ``True`` if at least one cycle exists.
        """
        try:
            nx.find_cycle(graph.graph)
            return True
        except nx.NetworkXNoCycle:
            return False

    # -- Path validation -----------------------------------------------------

    def validate_path(
        self,
        graph: AttackGraph,
        path: AttackPath,
        *,
        available_prerequisites: set[str] | None = None,
    ) -> PathValidationResult:
        """Perform comprehensive validation on an attack path.

        Checks that each edge's source connects to the previous edge's
        target, that all prerequisites are met, and that no edge is in a
        BLOCKED or FAILED state.

        Args:
            graph:                    The source attack graph.
            path:                     The path to validate.
            available_prerequisites:  Set of prerequisites currently met
                                      in the environment.  If ``None``,
                                      prerequisite checks are skipped.

        Returns:
            A :class:`PathValidationResult` with detailed findings.
        """
        issues: list[str] = []
        warnings: list[str] = []

        if not path.edges:
            issues.append("Path contains no edges")
            return PathValidationResult(
                is_valid=False, issues=issues, warnings=warnings,
            )

        # Chain continuity: each edge's target must be the next edge's source.
        for i in range(len(path.edges) - 1):
            current = path.edges[i]
            next_edge = path.edges[i + 1]
            if current.target_node_id != next_edge.source_node_id:
                issues.append(
                    f"Discontinuity at step {i + 1}: edge target "
                    f"{current.target_node_id!r} != next source "
                    f"{next_edge.source_node_id!r}"
                )

        # Node existence.
        for edge in path.edges:
            if edge.source_node_id not in graph:
                issues.append(f"Source node {edge.source_node_id!r} not in graph")
            if edge.target_node_id not in graph:
                issues.append(f"Target node {edge.target_node_id!r} not in graph")

        # Edge status.
        for edge in path.edges:
            if edge.status == EdgeStatus.BLOCKED:
                issues.append(f"Edge {edge.module_name!r} is BLOCKED")
            elif edge.status == EdgeStatus.FAILED:
                warnings.append(
                    f"Edge {edge.module_name!r} previously FAILED "
                    f"(probability now {edge.success_probability:.1%})"
                )

        # Prerequisite check.
        if available_prerequisites is not None:
            for edge in path.edges:
                missing = set(edge.prerequisites) - available_prerequisites
                if missing:
                    issues.append(
                        f"Edge {edge.module_name!r} missing prerequisites: "
                        f"{', '.join(sorted(missing))}"
                    )

        # Probability sanity.
        if path.cumulative_prob < 0.001:
            warnings.append(
                f"Extremely low cumulative probability: {path.cumulative_prob:.4%}"
            )

        is_valid = len(issues) == 0
        return PathValidationResult(
            is_valid=is_valid, issues=issues, warnings=warnings,
        )

    # -- Internal: DFS enumeration -------------------------------------------

    def _dfs_all_paths(
        self,
        graph: AttackGraph,
        current: str,
        target: str,
        max_depth: int,
        visited: set[str],
        current_edges: list[EscalationEdge],
        results: list[AttackPath],
    ) -> None:
        """Recursive DFS with cycle avoidance and depth limiting."""
        if current == target and current_edges:
            path = AttackPath(edges=list(current_edges))
            path.is_valid = self._validate_path(graph, path)
            results.append(path)
            return

        if len(current_edges) >= max_depth:
            return

        visited.add(current)

        for edge in self._get_traversable_edges(graph, current):
            neighbour = edge.target_node_id
            if neighbour in visited:
                continue  # Cycle avoidance.

            current_edges.append(edge)
            self._dfs_all_paths(
                graph, neighbour, target, max_depth,
                visited, current_edges, results,
            )
            current_edges.pop()

        visited.discard(current)

    # -- Internal: helpers ---------------------------------------------------

    def _get_traversable_edges(
        self,
        graph: AttackGraph,
        node_id: str,
    ) -> list[EscalationEdge]:
        """Return outgoing edges from *node_id* that are traversable."""
        return [
            e for e in graph.get_outgoing_edges(node_id)
            if e.status in self.TRAVERSABLE_STATUSES
        ]

    def _validate_path(self, graph: AttackGraph, path: AttackPath) -> bool:
        """Quick boolean validation of path continuity."""
        if not path.edges:
            return False
        return all(path.edges[i].target_node_id == path.edges[i + 1].source_node_id for i in range(len(path.edges) - 1))

    @staticmethod
    def _compute_edge_weight(
        edge: EscalationEdge,
        reliability_w: float,
        opsec_w: float,
        speed_w: float,
    ) -> float:
        """Compute a composite weight for a single edge.

        The weight is a non-negative float where *lower is better*.

        Args:
            edge:          The escalation edge.
            reliability_w: Weight for the reliability component.
            opsec_w:       Weight for the OPSEC cost component.
            speed_w:       Weight for the speed component.

        Returns:
            A non-negative float representing the edge cost.
        """
        # Reliability: invert probability so lower probability = higher cost.
        rel_cost = (1.0 - edge.success_probability)

        # OPSEC: normalise against a maximum of 15 (the loudest rating).
        opsec_norm = edge.opsec_cost / 15.0

        # Speed: normalise against a maximum of 120 seconds.
        speed_norm = min(edge.speed_estimate / 120.0, 1.0)

        weight = (
            reliability_w * rel_cost
            + opsec_w * opsec_norm
            + speed_w * speed_norm
        )
        # Ensure non-negative (Dijkstra requirement).
        return max(weight, 0.001)

    @staticmethod
    def _validate_endpoints(
        graph: AttackGraph, source_id: str, target_id: str,
    ) -> None:
        """Raise :class:`ValueError` if either endpoint is missing."""
        if source_id not in graph:
            raise ValueError(f"Source node {source_id!r} not found in graph")
        if target_id not in graph:
            raise ValueError(f"Target node {target_id!r} not found in graph")


# ---------------------------------------------------------------------------
# PathValidationResult
# ---------------------------------------------------------------------------


@dataclass
class PathValidationResult:
    """Detailed result of path validation.

    Attributes:
        is_valid: Whether the path passed all hard checks.
        issues:   List of blocking issues (path is invalid if non-empty).
        warnings: List of non-blocking concerns.
    """

    is_valid: bool = True
    issues: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "is_valid": self.is_valid,
            "issues": self.issues,
            "warnings": self.warnings,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PathValidationResult:
        """Reconstruct from a dictionary."""
        return cls(
            is_valid=data.get("is_valid", True),
            issues=data.get("issues", []),
            warnings=data.get("warnings", []),
        )

    def __repr__(self) -> str:
        return (
            f"<PathValidationResult valid={self.is_valid} "
            f"issues={len(self.issues)} warnings={len(self.warnings)}>"
        )

    def __bool__(self) -> bool:
        return self.is_valid
