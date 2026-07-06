"""
winxploit.attack_path.graph_builder - Attack Graph Construction Engine
=====================================================================

Builds and maintains a directed graph that models privilege escalation
paths across one or more Windows hosts.  Nodes represent *privilege
states* (user context + integrity level on a specific host) and edges
represent *escalation modules* that can transition between states.

The graph is backed by a NetworkX ``DiGraph`` and exposes typed
dataclasses for nodes, edges, and the graph itself, together with full
JSON serialisation so the graph can be persisted between sessions.

Usage::

    from winxploit.attack_path.graph_builder import (
        AttackGraphBuilder, PrivilegeLevel,
    )

    builder = AttackGraphBuilder()
    graph = builder.build_from_recon(recon_data, available_modules)
    modules = graph.get_applicable_modules(current_node)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any

import networkx as nx  # type: ignore[import-untyped]

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class PrivilegeLevel(IntEnum):
    """Ordered privilege levels on a Windows host.

    The integer values define a strict ordering so that comparisons such
    as ``PrivilegeLevel.USER < PrivilegeLevel.ADMIN`` work naturally.
    """

    GUEST = 0
    USER = 1
    POWER_USER = 2
    ADMIN = 3
    SYSTEM = 4

    @classmethod
    def from_string(cls, value: str) -> PrivilegeLevel:
        """Parse a privilege level from a case-insensitive string.

        Args:
            value: One of ``"guest"``, ``"user"``, ``"power_user"``,
                   ``"admin"``, or ``"system"``.

        Returns:
            The corresponding :class:`PrivilegeLevel` member.

        Raises:
            ValueError: If the string does not match any known level.
        """
        normalised = value.strip().upper()
        mapping: dict[str, PrivilegeLevel] = {
            "GUEST": cls.GUEST,
            "USER": cls.USER,
            "POWER_USER": cls.POWER_USER,
            "POWERUSER": cls.POWER_USER,
            "ADMIN": cls.ADMIN,
            "ADMINISTRATOR": cls.ADMIN,
            "SYSTEM": cls.SYSTEM,
            "NT AUTHORITY\\SYSTEM": cls.SYSTEM,
        }
        if normalised in mapping:
            return mapping[normalised]
        raise ValueError(
            f"Unknown privilege level: {value!r}.  "
            f"Expected one of: {', '.join(sorted(mapping))}"
        )


class IntegrityLevel(StrEnum):
    """Windows integrity levels (mandatory integrity control)."""

    UNTRUSTED = "untrusted"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    SYSTEM = "system"

    @classmethod
    def from_string(cls, value: str) -> IntegrityLevel:
        """Parse from a case-insensitive string.

        Returns:
            The corresponding :class:`IntegrityLevel` member.

        Raises:
            ValueError: If the string does not map to a known level.
        """
        normalised = value.strip().lower()
        for member in cls:
            if member.value == normalised:
                return member
        raise ValueError(f"Unknown integrity level: {value!r}")


class EdgeStatus(StrEnum):
    """Tracks whether an escalation edge has been attempted."""

    AVAILABLE = "available"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class PrivilegeNode:
    """A node in the attack graph representing a privilege state.

    A privilege state is the combination of a user context, privilege
    level, integrity level, and host.  Two nodes with the same fields
    compare equal and produce the same ``node_id``.

    Attributes:
        privilege_level: The Windows privilege tier.
        user_context:    ``DOMAIN\\user`` or local user string.
        host:            Target hostname or IP address.
        integrity_level: Windows integrity level.
        is_domain_admin: Whether the user context has Domain Admin rights.
        node_id:         Deterministic identifier derived from fields.
        metadata:        Arbitrary additional metadata.
    """

    privilege_level: PrivilegeLevel
    user_context: str
    host: str
    integrity_level: IntegrityLevel = IntegrityLevel.MEDIUM
    is_domain_admin: bool = False
    node_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = self._compute_id()

    # -- Identity helpers ----------------------------------------------------

    def _compute_id(self) -> str:
        """Compute a stable, human-readable node identifier."""
        return (
            f"{self.host}::{self.user_context}::"
            f"{self.privilege_level.name}::{self.integrity_level.value}"
        )

    @property
    def display_name(self) -> str:
        """Short human-readable label for display in graphs."""
        return f"{self.user_context}@{self.host} [{self.privilege_level.name}]"

    # -- Comparison ----------------------------------------------------------

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PrivilegeNode):
            return NotImplemented
        return self.node_id == other.node_id

    def __hash__(self) -> int:
        return hash(self.node_id)

    # -- Serialisation -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "node_id": self.node_id,
            "privilege_level": self.privilege_level.name,
            "user_context": self.user_context,
            "host": self.host,
            "integrity_level": self.integrity_level.value,
            "is_domain_admin": self.is_domain_admin,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PrivilegeNode:
        """Reconstruct a :class:`PrivilegeNode` from a dictionary."""
        return cls(
            privilege_level=PrivilegeLevel[data["privilege_level"]],
            user_context=data["user_context"],
            host=data["host"],
            integrity_level=IntegrityLevel(data.get("integrity_level", "medium")),
            is_domain_admin=data.get("is_domain_admin", False),
            node_id=data.get("node_id", ""),
            metadata=data.get("metadata", {}),
        )


@dataclass
class EscalationEdge:
    """An edge in the attack graph representing a single escalation step.

    Attributes:
        module_name:         Fully qualified module path (e.g. ``"escalate/potato/godpotato"``).
        source_node_id:      Node ID of the source privilege state.
        target_node_id:      Node ID of the target privilege state.
        source_privilege:    Privilege level required to execute.
        target_privilege:    Privilege level attained on success.
        prerequisites:       Conditions that must be met (e.g. ``["SeImpersonatePrivilege"]``).
        success_probability: Estimated probability of success (0.0 -- 1.0).
        opsec_cost:          Composite OPSEC cost score (lower is stealthier).
        speed_estimate:      Estimated execution time in seconds.
        reliability:         Module reliability rating.
        mitre_techniques:    Associated MITRE ATT&CK technique IDs.
        status:              Current edge status (available, succeeded, failed, blocked).
        edge_id:             Unique edge identifier.
        metadata:            Arbitrary additional metadata.
    """

    module_name: str
    source_node_id: str
    target_node_id: str
    source_privilege: PrivilegeLevel
    target_privilege: PrivilegeLevel
    prerequisites: list[str] = field(default_factory=list)
    success_probability: float = 0.5
    opsec_cost: float = 5.0
    speed_estimate: float = 30.0
    reliability: str = "experimental"
    mitre_techniques: list[str] = field(default_factory=list)
    status: EdgeStatus = EdgeStatus.AVAILABLE
    edge_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.success_probability <= 1.0:
            raise ValueError(
                f"success_probability must be in [0.0, 1.0], "
                f"got {self.success_probability}"
            )
        if self.opsec_cost < 0.0:
            raise ValueError(f"opsec_cost must be >= 0, got {self.opsec_cost}")
        if self.speed_estimate < 0.0:
            raise ValueError(f"speed_estimate must be >= 0, got {self.speed_estimate}")
        if not self.edge_id:
            self.edge_id = (
                f"{self.source_node_id}--[{self.module_name}]-->{self.target_node_id}"
            )

    @property
    def display_label(self) -> str:
        """Short label for graph visualisation."""
        prob = f"{self.success_probability:.0%}"
        return f"{self.module_name} ({prob})"

    # -- Serialisation -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "edge_id": self.edge_id,
            "module_name": self.module_name,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "source_privilege": self.source_privilege.name,
            "target_privilege": self.target_privilege.name,
            "prerequisites": self.prerequisites,
            "success_probability": self.success_probability,
            "opsec_cost": self.opsec_cost,
            "speed_estimate": self.speed_estimate,
            "reliability": self.reliability,
            "mitre_techniques": self.mitre_techniques,
            "status": self.status.value,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EscalationEdge:
        """Reconstruct an :class:`EscalationEdge` from a dictionary."""
        return cls(
            module_name=data["module_name"],
            source_node_id=data["source_node_id"],
            target_node_id=data["target_node_id"],
            source_privilege=PrivilegeLevel[data["source_privilege"]],
            target_privilege=PrivilegeLevel[data["target_privilege"]],
            prerequisites=data.get("prerequisites", []),
            success_probability=data.get("success_probability", 0.5),
            opsec_cost=data.get("opsec_cost", 5.0),
            speed_estimate=data.get("speed_estimate", 30.0),
            reliability=data.get("reliability", "experimental"),
            mitre_techniques=data.get("mitre_techniques", []),
            status=EdgeStatus(data.get("status", "available")),
            edge_id=data.get("edge_id", ""),
            metadata=data.get("metadata", {}),
        )


# ---------------------------------------------------------------------------
# AttackGraph
# ---------------------------------------------------------------------------


class AttackGraph:
    """A typed wrapper around a NetworkX DiGraph for privilege escalation paths.

    Nodes are :class:`PrivilegeNode` instances and edges carry
    :class:`EscalationEdge` payloads.  The graph supports multi-host
    topologies for lateral movement scenarios.

    Example::

        graph = AttackGraph()
        graph.add_node(PrivilegeNode(
            privilege_level=PrivilegeLevel.USER,
            user_context="CORP\\\\jdoe",
            host="WORKSTATION01",
        ))
    """

    def __init__(self) -> None:
        self._graph: nx.DiGraph = nx.DiGraph()
        self._nodes: dict[str, PrivilegeNode] = {}
        self._edges: dict[str, EscalationEdge] = {}

    # -- Properties ----------------------------------------------------------

    @property
    def graph(self) -> nx.DiGraph:
        """The underlying NetworkX DiGraph."""
        return self._graph

    @property
    def node_count(self) -> int:
        """Number of nodes in the graph."""
        return self._graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        """Number of edges in the graph."""
        return self._graph.number_of_edges()

    @property
    def nodes(self) -> dict[str, PrivilegeNode]:
        """Mapping of node IDs to :class:`PrivilegeNode` objects."""
        return dict(self._nodes)

    @property
    def edges(self) -> dict[str, EscalationEdge]:
        """Mapping of edge IDs to :class:`EscalationEdge` objects."""
        return dict(self._edges)

    # -- Node operations -----------------------------------------------------

    def add_node(self, node: PrivilegeNode) -> str:
        """Add a privilege node to the graph.

        If a node with the same ``node_id`` already exists, its metadata
        is updated in-place rather than duplicated.

        Args:
            node: The privilege node to add.

        Returns:
            The ``node_id`` of the (possibly existing) node.
        """
        if node.node_id in self._nodes:
            existing = self._nodes[node.node_id]
            existing.metadata.update(node.metadata)
            logger.debug("Updated existing node: %s", node.node_id)
            return node.node_id

        self._nodes[node.node_id] = node
        self._graph.add_node(node.node_id, data=node)
        logger.debug("Added node: %s", node.node_id)
        return node.node_id

    def get_node(self, node_id: str) -> PrivilegeNode | None:
        """Retrieve a node by its identifier.

        Args:
            node_id: The unique node identifier.

        Returns:
            The :class:`PrivilegeNode`, or ``None`` if not found.
        """
        return self._nodes.get(node_id)

    def remove_node(self, node_id: str) -> bool:
        """Remove a node and all incident edges from the graph.

        Args:
            node_id: The unique node identifier.

        Returns:
            ``True`` if the node existed and was removed.
        """
        if node_id not in self._nodes:
            return False

        # Remove incident edges from our tracking dict.
        edges_to_remove = [
            eid for eid, e in self._edges.items()
            if e.source_node_id == node_id or e.target_node_id == node_id
        ]
        for eid in edges_to_remove:
            del self._edges[eid]

        del self._nodes[node_id]
        self._graph.remove_node(node_id)
        logger.debug("Removed node: %s", node_id)
        return True

    def get_nodes_by_host(self, host: str) -> list[PrivilegeNode]:
        """Return all nodes belonging to a specific host.

        Args:
            host: Hostname or IP to filter on.

        Returns:
            List of matching :class:`PrivilegeNode` objects.
        """
        normalised = host.strip().upper()
        return [
            n for n in self._nodes.values()
            if n.host.strip().upper() == normalised
        ]

    def get_nodes_by_privilege(
        self, privilege_level: PrivilegeLevel
    ) -> list[PrivilegeNode]:
        """Return all nodes at a given privilege level.

        Args:
            privilege_level: The privilege tier to filter on.

        Returns:
            List of matching :class:`PrivilegeNode` objects.
        """
        return [
            n for n in self._nodes.values()
            if n.privilege_level == privilege_level
        ]

    # -- Edge operations -----------------------------------------------------

    def add_edge(self, edge: EscalationEdge) -> str:
        """Add an escalation edge to the graph.

        Both the source and target nodes **must** already exist in the
        graph.  If an edge with the same ``edge_id`` already exists, it
        is replaced.

        Args:
            edge: The escalation edge to add.

        Returns:
            The ``edge_id`` of the added edge.

        Raises:
            ValueError: If the source or target node does not exist.
        """
        if edge.source_node_id not in self._nodes:
            raise ValueError(
                f"Source node {edge.source_node_id!r} does not exist in graph"
            )
        if edge.target_node_id not in self._nodes:
            raise ValueError(
                f"Target node {edge.target_node_id!r} does not exist in graph"
            )

        self._edges[edge.edge_id] = edge
        self._graph.add_edge(
            edge.source_node_id,
            edge.target_node_id,
            key=edge.edge_id,
            data=edge,
        )
        logger.debug("Added edge: %s", edge.edge_id)
        return edge.edge_id

    def get_edge(self, edge_id: str) -> EscalationEdge | None:
        """Retrieve an edge by its identifier."""
        return self._edges.get(edge_id)

    def remove_edge(self, module_name: str) -> int:
        """Remove all edges that use a specific module.

        Args:
            module_name: The module name to filter on.

        Returns:
            The number of edges removed.
        """
        to_remove = [
            eid for eid, e in self._edges.items()
            if e.module_name == module_name
        ]
        for eid in to_remove:
            edge = self._edges.pop(eid)
            if self._graph.has_edge(edge.source_node_id, edge.target_node_id):
                self._graph.remove_edge(edge.source_node_id, edge.target_node_id)
        logger.debug("Removed %d edge(s) for module %s", len(to_remove), module_name)
        return len(to_remove)

    def remove_edge_by_id(self, edge_id: str) -> bool:
        """Remove a single edge by its unique identifier.

        Args:
            edge_id: The edge identifier.

        Returns:
            ``True`` if the edge existed and was removed.
        """
        if edge_id not in self._edges:
            return False
        edge = self._edges.pop(edge_id)
        if self._graph.has_edge(edge.source_node_id, edge.target_node_id):
            self._graph.remove_edge(edge.source_node_id, edge.target_node_id)
        return True

    def get_outgoing_edges(self, node_id: str) -> list[EscalationEdge]:
        """Return all edges leaving a given node.

        Args:
            node_id: The source node identifier.

        Returns:
            List of :class:`EscalationEdge` objects.
        """
        return [
            e for e in self._edges.values()
            if e.source_node_id == node_id
        ]

    def get_incoming_edges(self, node_id: str) -> list[EscalationEdge]:
        """Return all edges arriving at a given node.

        Args:
            node_id: The target node identifier.

        Returns:
            List of :class:`EscalationEdge` objects.
        """
        return [
            e for e in self._edges.values()
            if e.target_node_id == node_id
        ]

    def get_edges_by_module(self, module_name: str) -> list[EscalationEdge]:
        """Return all edges that use a specific module.

        Args:
            module_name: Module path to filter on.

        Returns:
            List of matching :class:`EscalationEdge` objects.
        """
        return [
            e for e in self._edges.values()
            if e.module_name == module_name
        ]

    # -- Query helpers -------------------------------------------------------

    def get_applicable_modules(
        self, current_node_id: str
    ) -> list[EscalationEdge]:
        """Return modules (edges) available from the current privilege state.

        Only edges whose status is :attr:`EdgeStatus.AVAILABLE` are
        returned.

        Args:
            current_node_id: The node representing the current state.

        Returns:
            List of available :class:`EscalationEdge` objects.
        """
        return [
            e for e in self.get_outgoing_edges(current_node_id)
            if e.status == EdgeStatus.AVAILABLE
        ]

    def get_hosts(self) -> list[str]:
        """Return a deduplicated list of all hosts present in the graph."""
        return sorted({n.host for n in self._nodes.values()})

    def has_path(self, source_id: str, target_id: str) -> bool:
        """Check whether any directed path exists between two nodes.

        Args:
            source_id: Start node identifier.
            target_id: Goal node identifier.

        Returns:
            ``True`` if at least one directed path exists.
        """
        if source_id not in self._nodes or target_id not in self._nodes:
            return False
        return nx.has_path(self._graph, source_id, target_id)

    # -- Graph update from module results ------------------------------------

    def update_from_result(
        self,
        module_name: str,
        success: bool,
        source_node_id: str,
        *,
        new_node: PrivilegeNode | None = None,
    ) -> None:
        """Update the graph after a module execution attempt.

        On success the target edge is marked :attr:`EdgeStatus.SUCCEEDED`.
        If ``new_node`` is provided, it is added to the graph (useful
        when a successful escalation reveals a new privilege state that
        was not modelled during initial graph construction).

        On failure the edge is marked :attr:`EdgeStatus.FAILED` and its
        success probability is reduced.

        Args:
            module_name:     The module that was executed.
            success:         Whether the module succeeded.
            source_node_id:  The node the module was executed from.
            new_node:        Optional new node discovered on success.
        """
        matching = [
            e for e in self._edges.values()
            if e.module_name == module_name and e.source_node_id == source_node_id
        ]

        if not matching:
            logger.warning(
                "No edge found for module %s from node %s",
                module_name,
                source_node_id,
            )
            return

        for edge in matching:
            if success:
                edge.status = EdgeStatus.SUCCEEDED
                logger.info(
                    "Edge %s marked SUCCEEDED", edge.edge_id,
                )
            else:
                edge.status = EdgeStatus.FAILED
                # Halve the probability for future scoring.
                edge.success_probability *= 0.5
                logger.info(
                    "Edge %s marked FAILED (probability -> %.2f)",
                    edge.edge_id,
                    edge.success_probability,
                )

        if success and new_node is not None:
            self.add_node(new_node)

    # -- Serialisation -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Serialise the entire graph to a JSON-safe dictionary."""
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges.values()],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackGraph:
        """Reconstruct an :class:`AttackGraph` from a dictionary.

        Args:
            data: Dictionary previously produced by :meth:`to_dict`.

        Returns:
            A fully populated :class:`AttackGraph`.
        """
        graph = cls()
        for node_data in data.get("nodes", []):
            graph.add_node(PrivilegeNode.from_dict(node_data))
        for edge_data in data.get("edges", []):
            graph.add_edge(EscalationEdge.from_dict(edge_data))
        return graph

    def to_json(self, *, indent: int = 2) -> str:
        """Serialise the graph to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_json(cls, json_str: str) -> AttackGraph:
        """Reconstruct an :class:`AttackGraph` from a JSON string."""
        data = json.loads(json_str)
        return cls.from_dict(data)

    # -- Dunder helpers ------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<AttackGraph nodes={self.node_count} edges={self.edge_count} "
            f"hosts={self.get_hosts()}>"
        )

    def __len__(self) -> int:
        return self.node_count

    def __contains__(self, node_id: str) -> bool:
        return node_id in self._nodes

    def __iter__(self) -> Iterator[PrivilegeNode]:
        return iter(self._nodes.values())


# ---------------------------------------------------------------------------
# AttackGraphBuilder
# ---------------------------------------------------------------------------


# Mapping from module metadata opsec_rating to numeric cost.
_OPSEC_RATING_COST: dict[str, float] = {
    "stealth": 1.0,
    "low": 3.0,
    "medium": 6.0,
    "high": 10.0,
    "loud": 15.0,
}

# Mapping from module reliability to a success probability modifier.
_RELIABILITY_PROBABILITY: dict[str, float] = {
    "stable": 0.85,
    "experimental": 0.55,
    "deprecated": 0.25,
}

# Default speed estimates by module category (seconds).
_CATEGORY_SPEED: dict[str, float] = {
    "potato": 10.0,
    "service": 15.0,
    "registry": 8.0,
    "kernel": 20.0,
    "token": 5.0,
    "uac": 12.0,
    "com": 15.0,
    "scheduled": 25.0,
    "credential": 30.0,
    "lateral": 45.0,
    "ad": 60.0,
}


class AttackGraphBuilder:
    """Constructs an :class:`AttackGraph` from recon data and available modules.

    The builder inspects Phase 2 recon results (system info, user context,
    installed patches, privileges) and Phase 3 escalation module metadata
    to determine which privilege transitions are feasible.  It then emits
    a directed graph of all modelled paths.

    Example::

        builder = AttackGraphBuilder()
        graph = builder.build_from_recon(recon_data, available_modules)
        paths = graph.get_applicable_modules(current_node_id)
    """

    def __init__(self) -> None:
        self._graph: AttackGraph | None = None

    # -- Public API ----------------------------------------------------------

    def build_from_recon(
        self,
        recon_data: dict[str, Any],
        available_modules: list[dict[str, Any]],
    ) -> AttackGraph:
        """Construct a full attack graph from reconnaissance results.

        Args:
            recon_data: Dictionary of Phase 2 recon output.  Expected keys:

                - ``"hosts"`` -- list of host dictionaries, each containing:
                    - ``"hostname"`` -- host identifier
                    - ``"current_user"`` -- ``DOMAIN\\user``
                    - ``"current_privilege"`` -- one of the :class:`PrivilegeLevel` names
                    - ``"integrity_level"`` -- Windows integrity level string
                    - ``"privileges"`` -- list of privilege strings (e.g. ``"SeImpersonatePrivilege"``)
                    - ``"os_version"`` -- Windows build string
                    - ``"installed_patches"`` -- list of KB identifiers
                    - ``"services"`` -- list of service dictionaries
                    - ``"scheduled_tasks"`` -- list of task dictionaries

                If ``"hosts"`` is absent, the top-level dict is treated
                as a single-host recon payload.

            available_modules: List of module metadata dictionaries.  Each
                should contain at least ``"name"``, ``"required_privileges"``,
                ``"opsec_rating"``, ``"reliability"``, ``"mitre_attack"``,
                and ``"target_os"``.

        Returns:
            A fully constructed :class:`AttackGraph`.
        """
        graph = AttackGraph()

        # Normalise to a list of hosts.
        hosts = recon_data.get("hosts")
        if hosts is None:
            hosts = [recon_data]

        for host_data in hosts:
            self._build_host_nodes(graph, host_data)
            self._build_host_edges(graph, host_data, available_modules)

        # Add lateral movement edges between hosts.
        if len(hosts) > 1:
            self._build_lateral_edges(graph, hosts, available_modules)

        self._graph = graph
        logger.info(
            "Built attack graph: %d nodes, %d edges",
            graph.node_count,
            graph.edge_count,
        )
        return graph

    def build_empty(self) -> AttackGraph:
        """Create and return an empty :class:`AttackGraph`.

        Useful for incremental construction via :meth:`AttackGraph.add_node`
        and :meth:`AttackGraph.add_edge`.

        Returns:
            An empty :class:`AttackGraph`.
        """
        self._graph = AttackGraph()
        return self._graph

    @property
    def current_graph(self) -> AttackGraph | None:
        """The most recently built graph, or ``None``."""
        return self._graph

    # -- Internal: node construction -----------------------------------------

    def _build_host_nodes(
        self,
        graph: AttackGraph,
        host_data: dict[str, Any],
    ) -> None:
        """Create privilege-level nodes for a single host."""
        hostname = host_data.get("hostname", host_data.get("host", "UNKNOWN"))
        current_user = host_data.get("current_user", "UNKNOWN")
        current_priv_str = host_data.get("current_privilege", "user")
        integrity_str = host_data.get("integrity_level", "medium")

        try:
            current_priv = PrivilegeLevel.from_string(current_priv_str)
        except ValueError:
            current_priv = PrivilegeLevel.USER
            logger.warning(
                "Unknown privilege level %r for host %s, defaulting to USER",
                current_priv_str,
                hostname,
            )

        try:
            integrity = IntegrityLevel.from_string(integrity_str)
        except ValueError:
            integrity = IntegrityLevel.MEDIUM

        # Current state node (always present).
        current_node = PrivilegeNode(
            privilege_level=current_priv,
            user_context=current_user,
            host=hostname,
            integrity_level=integrity,
            metadata={
                "is_current": True,
                "privileges": host_data.get("privileges", []),
                "os_version": host_data.get("os_version", ""),
            },
        )
        graph.add_node(current_node)

        # Target nodes for each higher privilege level.
        for level in PrivilegeLevel:
            if level <= current_priv:
                continue

            target_user = self._infer_target_user(level, hostname)
            target_integrity = self._infer_integrity(level)

            target_node = PrivilegeNode(
                privilege_level=level,
                user_context=target_user,
                host=hostname,
                integrity_level=target_integrity,
                metadata={"is_target": True},
            )
            graph.add_node(target_node)

    @staticmethod
    def _infer_target_user(level: PrivilegeLevel, host: str) -> str:
        """Infer the likely user context for a target privilege level."""
        mapping = {
            PrivilegeLevel.GUEST: "Guest",
            PrivilegeLevel.USER: "User",
            PrivilegeLevel.POWER_USER: "PowerUser",
            PrivilegeLevel.ADMIN: f"{host}\\Administrator",
            PrivilegeLevel.SYSTEM: "NT AUTHORITY\\SYSTEM",
        }
        return mapping.get(level, "UNKNOWN")

    @staticmethod
    def _infer_integrity(level: PrivilegeLevel) -> IntegrityLevel:
        """Infer the Windows integrity level for a privilege tier."""
        mapping = {
            PrivilegeLevel.GUEST: IntegrityLevel.LOW,
            PrivilegeLevel.USER: IntegrityLevel.MEDIUM,
            PrivilegeLevel.POWER_USER: IntegrityLevel.MEDIUM,
            PrivilegeLevel.ADMIN: IntegrityLevel.HIGH,
            PrivilegeLevel.SYSTEM: IntegrityLevel.SYSTEM,
        }
        return mapping.get(level, IntegrityLevel.MEDIUM)

    # -- Internal: edge construction -----------------------------------------

    def _build_host_edges(
        self,
        graph: AttackGraph,
        host_data: dict[str, Any],
        modules: list[dict[str, Any]],
    ) -> None:
        """Create escalation edges for a single host."""
        hostname = host_data.get("hostname", host_data.get("host", "UNKNOWN"))
        host_nodes = graph.get_nodes_by_host(hostname)
        user_privileges = set(host_data.get("privileges", []))
        os_version = host_data.get("os_version", "")
        installed_patches = set(host_data.get("installed_patches", []))

        for module in modules:
            mod_name = module.get("name", "")
            if not mod_name:
                continue

            # Determine source and target privilege levels from module metadata.
            source_level = self._resolve_source_level(module)
            target_level = self._resolve_target_level(module)

            if source_level is None or target_level is None:
                continue
            if target_level <= source_level:
                continue

            # Find matching source and target nodes on this host.
            source_nodes = [
                n for n in host_nodes
                if n.privilege_level == source_level
            ]
            target_nodes = [
                n for n in host_nodes
                if n.privilege_level == target_level
            ]

            if not source_nodes or not target_nodes:
                continue

            # Check prerequisites.
            prereqs = module.get("required_privileges", [])
            prereqs_met = all(p in user_privileges for p in prereqs)

            # Compute edge attributes.
            probability = self._compute_probability(
                module, prereqs_met, os_version, installed_patches,
            )
            opsec_cost = _OPSEC_RATING_COST.get(
                module.get("opsec_rating", "medium"), 6.0,
            )
            speed = self._estimate_speed(mod_name)
            reliability = module.get("reliability", "experimental")
            mitre = module.get("mitre_attack", [])

            for src in source_nodes:
                for tgt in target_nodes:
                    edge = EscalationEdge(
                        module_name=mod_name,
                        source_node_id=src.node_id,
                        target_node_id=tgt.node_id,
                        source_privilege=source_level,
                        target_privilege=target_level,
                        prerequisites=prereqs,
                        success_probability=probability,
                        opsec_cost=opsec_cost,
                        speed_estimate=speed,
                        reliability=reliability,
                        mitre_techniques=mitre,
                        status=(
                            EdgeStatus.AVAILABLE
                            if prereqs_met
                            else EdgeStatus.BLOCKED
                        ),
                        metadata={
                            "prerequisites_met": prereqs_met,
                            "os_compatible": True,
                        },
                    )
                    try:
                        graph.add_edge(edge)
                    except ValueError as exc:
                        logger.debug("Skipping edge: %s", exc)

    def _build_lateral_edges(
        self,
        graph: AttackGraph,
        hosts: list[dict[str, Any]],
        modules: list[dict[str, Any]],
    ) -> None:
        """Create lateral movement edges between hosts.

        Lateral movement edges connect high-privilege nodes on one host
        to low-privilege entry points on another host.
        """
        lateral_modules = [
            m for m in modules
            if "lateral" in m.get("name", "").lower()
        ]
        if not lateral_modules:
            return

        host_admin_nodes: dict[str, list[PrivilegeNode]] = {}
        for host_data in hosts:
            hostname = host_data.get("hostname", host_data.get("host", "UNKNOWN"))
            host_admin_nodes[hostname] = [
                n for n in graph.get_nodes_by_host(hostname)
                if n.privilege_level >= PrivilegeLevel.ADMIN
            ]

        host_entry_nodes: dict[str, list[PrivilegeNode]] = {}
        for host_data in hosts:
            hostname = host_data.get("hostname", host_data.get("host", "UNKNOWN"))
            host_entry_nodes[hostname] = [
                n for n in graph.get_nodes_by_host(hostname)
                if n.privilege_level == PrivilegeLevel.USER
                or n.privilege_level == PrivilegeLevel.ADMIN
            ]

        for src_host, admin_nodes in host_admin_nodes.items():
            for dst_host, entry_nodes in host_entry_nodes.items():
                if src_host == dst_host:
                    continue
                for mod in lateral_modules:
                    for src_node in admin_nodes:
                        for dst_node in entry_nodes:
                            edge = EscalationEdge(
                                module_name=mod.get("name", "lateral/unknown"),
                                source_node_id=src_node.node_id,
                                target_node_id=dst_node.node_id,
                                source_privilege=src_node.privilege_level,
                                target_privilege=dst_node.privilege_level,
                                prerequisites=mod.get("required_privileges", []),
                                success_probability=0.6,
                                opsec_cost=_OPSEC_RATING_COST.get(
                                    mod.get("opsec_rating", "high"), 10.0,
                                ),
                                speed_estimate=_CATEGORY_SPEED.get("lateral", 45.0),
                                reliability=mod.get("reliability", "experimental"),
                                mitre_techniques=mod.get("mitre_attack", []),
                                metadata={"lateral_movement": True},
                            )
                            with contextlib.suppress(ValueError):
                                graph.add_edge(edge)

    # -- Internal: probability & speed helpers -------------------------------

    @staticmethod
    def _resolve_source_level(
        module: dict[str, Any],
    ) -> PrivilegeLevel | None:
        """Determine the source privilege level from module metadata."""
        source = module.get("source_privilege")
        if source:
            try:
                return PrivilegeLevel.from_string(source)
            except ValueError:
                pass

        # Infer from module category.
        name = module.get("name", "").lower()
        if "uac" in name:
            return PrivilegeLevel.ADMIN  # UAC bypass: admin with medium integrity
        if "potato" in name or "token" in name:
            return PrivilegeLevel.USER
        if "service" in name or "registry" in name:
            return PrivilegeLevel.USER
        if "kernel" in name:
            return PrivilegeLevel.USER
        if "lateral" in name:
            return PrivilegeLevel.ADMIN
        if "credential" in name:
            return PrivilegeLevel.ADMIN

        return PrivilegeLevel.USER

    @staticmethod
    def _resolve_target_level(
        module: dict[str, Any],
    ) -> PrivilegeLevel | None:
        """Determine the target privilege level from module metadata."""
        target = module.get("target_privilege")
        if target:
            try:
                return PrivilegeLevel.from_string(target)
            except ValueError:
                pass

        name = module.get("name", "").lower()
        if "potato" in name or "token" in name:
            return PrivilegeLevel.SYSTEM
        if "uac" in name:
            return PrivilegeLevel.ADMIN  # Elevates integrity, not priv level per se
        if "service" in name:
            return PrivilegeLevel.SYSTEM
        if "kernel" in name:
            return PrivilegeLevel.SYSTEM
        if "registry" in name:
            return PrivilegeLevel.ADMIN

        return PrivilegeLevel.ADMIN

    @staticmethod
    def _compute_probability(
        module: dict[str, Any],
        prereqs_met: bool,
        os_version: str,
        installed_patches: set[str],
    ) -> float:
        """Compute the success probability for a module on a specific host."""
        base = _RELIABILITY_PROBABILITY.get(
            module.get("reliability", "experimental"), 0.55,
        )

        if not prereqs_met:
            base *= 0.1  # Drastically lower if prerequisites not met.

        # OS compatibility penalty.
        target_os = module.get("target_os", [])
        if target_os and os_version:
            os_match = any(
                os_ver.lower() in os_version.lower() for os_ver in target_os
            )
            if not os_match:
                base *= 0.3

        # Patch factor -- if the module references specific patches that are
        # installed, the exploit is likely patched.
        blocked_patches = set(module.get("blocked_by_patches", []))
        if blocked_patches & installed_patches:
            base *= 0.05

        return round(min(max(base, 0.01), 0.99), 3)

    @staticmethod
    def _estimate_speed(module_name: str) -> float:
        """Estimate execution speed from the module name category."""
        name_lower = module_name.lower()
        for category, speed in _CATEGORY_SPEED.items():
            if category in name_lower:
                return speed
        return 30.0  # Default fallback.
