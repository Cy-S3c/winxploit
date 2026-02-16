"""
winxploit.integrations.bloodhound.path_import - BloodHound Path Importer
==========================================================================

Imports BloodHound attack paths into the Winxploit attack graph
(Phase 5) by converting BloodHound nodes and relationships into
:class:`PrivilegeNode` and :class:`EscalationEdge` objects.

**Conversion Mapping**:

BloodHound nodes are mapped to :class:`PrivilegeNode`:

- ``User`` nodes --> USER privilege level (or ADMIN if DA member).
- ``Computer`` nodes --> ADMIN or SYSTEM privilege level.
- ``Group`` nodes --> represented as metadata on connected user nodes.
- ``Domain`` nodes --> SYSTEM privilege level on the DC.
- ``GPO`` / ``OU`` nodes --> represented as metadata.

BloodHound relationships are mapped to :class:`EscalationEdge`:

- ``MemberOf`` --> group membership (implicit privilege).
- ``AdminTo`` --> local admin access.
- ``HasSession`` --> session access (credential reuse).
- ``GenericAll``, ``GenericWrite`` --> ACL abuse module.
- ``WriteDACL``, ``WriteOwner`` --> ACL abuse module.
- ``ForceChangePassword`` --> password reset.
- ``AllowedToDelegate`` --> delegation abuse.
- ``AllowedToAct`` --> RBCD abuse.
- ``DCSync`` / ``GetChanges*`` --> DCSync module.
- ``CanRDP``, ``CanPSRemote`` --> remote access.
- ``Contains``, ``GpLink`` --> GPO abuse paths.

**Usage**::

    from winxploit.integrations.bloodhound.path_import import BloodHoundPathImporter
    from winxploit.integrations.bloodhound.query_engine import BloodHoundQueryEngine
    from winxploit.attack_path.graph_builder import AttackGraph

    engine = BloodHoundQueryEngine(...)
    importer = BloodHoundPathImporter()

    # Import all DA paths
    graph = AttackGraph()
    importer.import_all_da_paths(engine, graph)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import logging
from typing import Any

from winxploit.attack_path.graph_builder import (
    AttackGraph,
    EdgeStatus,
    EscalationEdge,
    IntegrityLevel,
    PrivilegeLevel,
    PrivilegeNode,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants -- BloodHound relationship to module mapping
# ---------------------------------------------------------------------------

_RELATIONSHIP_MODULE_MAP: dict[str, str] = {
    "AdminTo": "lateral/psexec",
    "HasSession": "credential/lsass/minidump",
    "GenericAll": "ad/acl_abuse",
    "GenericWrite": "ad/acl_abuse",
    "WriteDACL": "ad/acl_abuse",
    "WriteOwner": "ad/acl_abuse",
    "Owns": "ad/acl_abuse",
    "ForceChangePassword": "ad/acl_abuse",
    "AddMember": "ad/acl_abuse",
    "AllowedToDelegate": "ad/delegation",
    "AllowedToAct": "ad/delegation",
    "ReadLAPSPassword": "ad/laps",
    "ReadGMSAPassword": "ad/gmsa",
    "DCSync": "credential/kerberos/dcsync",
    "GetChanges": "credential/kerberos/dcsync",
    "GetChangesAll": "credential/kerberos/dcsync",
    "CanRDP": "lateral/rdp",
    "CanPSRemote": "lateral/winrm",
    "ExecuteDCOM": "lateral/dcomexec",
    "SQLAdmin": "lateral/mssql",
    "HasSIDHistory": "ad/acl_abuse",
    "GpLink": "ad/gpo_abuse",
    "Contains": "ad/gpo_abuse",
    "AddKeyCredentialLink": "ad/shadow_credentials",
    "WriteSPN": "credential/kerberos/kerberoast",
    "AddSelf": "ad/acl_abuse",
}

# OPSEC cost mapping for BloodHound relationship types
_RELATIONSHIP_OPSEC_COST: dict[str, float] = {
    "MemberOf": 0.0,
    "AdminTo": 10.0,
    "HasSession": 8.0,
    "GenericAll": 6.0,
    "GenericWrite": 6.0,
    "WriteDACL": 7.0,
    "WriteOwner": 7.0,
    "ForceChangePassword": 5.0,
    "AllowedToDelegate": 6.0,
    "AllowedToAct": 6.0,
    "ReadLAPSPassword": 2.0,
    "ReadGMSAPassword": 2.0,
    "DCSync": 8.0,
    "CanRDP": 5.0,
    "CanPSRemote": 5.0,
    "ExecuteDCOM": 8.0,
    "HasSIDHistory": 3.0,
    "GpLink": 9.0,
    "AddKeyCredentialLink": 6.0,
}

# Success probability estimates for BloodHound edges
_RELATIONSHIP_PROBABILITY: dict[str, float] = {
    "MemberOf": 1.0,
    "AdminTo": 0.85,
    "HasSession": 0.7,
    "GenericAll": 0.9,
    "GenericWrite": 0.85,
    "WriteDACL": 0.85,
    "WriteOwner": 0.85,
    "ForceChangePassword": 0.9,
    "AllowedToDelegate": 0.75,
    "AllowedToAct": 0.75,
    "ReadLAPSPassword": 0.95,
    "ReadGMSAPassword": 0.95,
    "DCSync": 0.9,
    "CanRDP": 0.8,
    "CanPSRemote": 0.8,
    "ExecuteDCOM": 0.75,
    "HasSIDHistory": 0.9,
    "GpLink": 0.7,
    "AddKeyCredentialLink": 0.8,
}

# MITRE technique mapping for BloodHound relationships
_RELATIONSHIP_MITRE: dict[str, list[str]] = {
    "AdminTo": ["T1021.002"],
    "HasSession": ["T1003"],
    "GenericAll": ["T1222.001"],
    "GenericWrite": ["T1222.001"],
    "WriteDACL": ["T1222.001"],
    "WriteOwner": ["T1222.001"],
    "ForceChangePassword": ["T1222.001"],
    "AllowedToDelegate": ["T1558"],
    "AllowedToAct": ["T1558"],
    "ReadLAPSPassword": ["T1555"],
    "ReadGMSAPassword": ["T1555"],
    "DCSync": ["T1003.006"],
    "CanRDP": ["T1021.001"],
    "CanPSRemote": ["T1021.006"],
    "ExecuteDCOM": ["T1021.003"],
    "GpLink": ["T1484.001"],
    "AddKeyCredentialLink": ["T1556.006"],
}


# ---------------------------------------------------------------------------
# BloodHoundPathImporter
# ---------------------------------------------------------------------------


class BloodHoundPathImporter:
    """Import BloodHound attack paths into the Winxploit attack graph.

    Converts BloodHound Neo4j nodes and relationships into Winxploit's
    :class:`PrivilegeNode` and :class:`EscalationEdge` objects for
    integration with the Phase 5 attack path intelligence layer.

    Example::

        importer = BloodHoundPathImporter()
        graph = AttackGraph()

        # Import a single path from a query result
        importer.import_path(path_dict, graph)

        # Import all DA paths from the query engine
        importer.import_all_da_paths(query_engine, graph)
    """

    def __init__(self) -> None:
        self._imported_nodes: dict[str, PrivilegeNode] = {}
        self._imported_edges: list[EscalationEdge] = []
        self._stats: dict[str, int] = {
            "nodes_imported": 0,
            "edges_imported": 0,
            "paths_imported": 0,
            "nodes_skipped": 0,
            "edges_skipped": 0,
        }

    # -- Properties ----------------------------------------------------------

    @property
    def imported_nodes(self) -> dict[str, PrivilegeNode]:
        """Mapping of imported node IDs to PrivilegeNode objects."""
        return dict(self._imported_nodes)

    @property
    def imported_edges(self) -> list[EscalationEdge]:
        """List of imported EscalationEdge objects."""
        return list(self._imported_edges)

    @property
    def statistics(self) -> dict[str, int]:
        """Import statistics."""
        return dict(self._stats)

    # -- Import methods ------------------------------------------------------

    def import_path(
        self,
        neo4j_path: dict[str, Any],
        graph: AttackGraph,
    ) -> int:
        """Import a single BloodHound path into the attack graph.

        Args:
            neo4j_path: Serialized Neo4j path dictionary with ``nodes``
                        and ``relationships`` keys.
            graph:      Target :class:`AttackGraph` to import into.

        Returns:
            Number of edges imported from this path.
        """
        nodes = neo4j_path.get("nodes", [])
        relationships = neo4j_path.get("relationships", [])

        if not nodes or not relationships:
            return 0

        edges_imported = 0

        # Import nodes
        node_id_map: dict[str, str] = {}  # BH node ID -> Winxploit node ID
        for bh_node in nodes:
            priv_node = self._convert_node(bh_node)
            if priv_node:
                graph.add_node(priv_node)
                bh_id = bh_node.get("id", str(id(bh_node)))
                node_id_map[bh_id] = priv_node.node_id
                self._imported_nodes[priv_node.node_id] = priv_node
                self._stats["nodes_imported"] += 1

        # Import relationships as edges
        for bh_rel in relationships:
            edge = self._convert_relationship(bh_rel, node_id_map, nodes)
            if edge:
                try:
                    graph.add_edge(edge)
                    self._imported_edges.append(edge)
                    self._stats["edges_imported"] += 1
                    edges_imported += 1
                except ValueError as exc:
                    logger.debug("Skipping edge: %s", exc)
                    self._stats["edges_skipped"] += 1
            else:
                self._stats["edges_skipped"] += 1

        self._stats["paths_imported"] += 1
        return edges_imported

    def import_all_da_paths(
        self,
        query_engine: Any,
        graph: AttackGraph | None = None,
        da_group: str = "DOMAIN ADMINS@CORP.LOCAL",
    ) -> AttackGraph:
        """Import all paths to Domain Admins from owned principals.

        Queries the BloodHound database for shortest paths from all
        owned nodes to Domain Admins, and imports each path into the
        attack graph.

        Args:
            query_engine: A :class:`BloodHoundQueryEngine` instance.
            graph:        Target :class:`AttackGraph` (created if None).
            da_group:     Domain Admins group name.

        Returns:
            The populated :class:`AttackGraph`.
        """
        if graph is None:
            graph = AttackGraph()

        # Query for paths from owned principals
        result = query_engine.execute_query(
            "MATCH (source {owned: true}) "
            "MATCH (target:Group {name: $da_group}) "
            "MATCH p = shortestPath((source)-[*1..]->(target)) "
            "WHERE length(p) > 0 "
            "RETURN source.name AS owned_principal, p",
            {"da_group": da_group},
        )

        if not result.success:
            logger.error("Failed to query DA paths: %s", result.error)
            return graph

        total_edges = 0
        for path_dict in result.paths:
            edges = self.import_path(path_dict, graph)
            total_edges += edges

        logger.info(
            "Imported %d DA paths with %d edges into attack graph",
            len(result.paths),
            total_edges,
        )
        return graph

    def import_query_result(
        self,
        query_result: Any,
        graph: AttackGraph,
    ) -> int:
        """Import all paths from a query result into the attack graph.

        Args:
            query_result: A :class:`QueryResult` from the query engine.
            graph:        Target :class:`AttackGraph`.

        Returns:
            Total number of edges imported.
        """
        total_edges = 0
        for path_dict in query_result.paths:
            edges = self.import_path(path_dict, graph)
            total_edges += edges
        return total_edges

    def merge_with_attack_graph(
        self,
        graph: AttackGraph,
        bloodhound_graph: AttackGraph | None = None,
    ) -> AttackGraph:
        """Merge imported BloodHound data with an existing attack graph.

        Combines BloodHound-derived nodes and edges with locally
        discovered escalation paths.  Duplicate nodes (same ``node_id``)
        have their metadata merged.

        Args:
            graph:            The primary Winxploit attack graph.
            bloodhound_graph: Optional separate BloodHound graph to merge
                              (defaults to imported nodes/edges).

        Returns:
            The merged :class:`AttackGraph`.
        """
        if bloodhound_graph:
            # Merge nodes from BloodHound graph
            for node in bloodhound_graph:
                existing = graph.get_node(node.node_id)
                if existing:
                    existing.metadata.update(node.metadata)
                    existing.metadata["bloodhound_imported"] = True
                else:
                    node.metadata["bloodhound_imported"] = True
                    graph.add_node(node)

            # Merge edges
            for edge in bloodhound_graph.edges.values():
                with contextlib.suppress(ValueError):
                    graph.add_edge(edge)
        else:
            # Merge from internal imported state
            for node in self._imported_nodes.values():
                existing = graph.get_node(node.node_id)
                if existing:
                    existing.metadata.update(node.metadata)
                    existing.metadata["bloodhound_imported"] = True
                else:
                    node.metadata["bloodhound_imported"] = True
                    graph.add_node(node)

            for edge in self._imported_edges:
                with contextlib.suppress(ValueError):
                    graph.add_edge(edge)

        logger.info(
            "Merged BloodHound data: graph now has %d nodes, %d edges",
            graph.node_count,
            graph.edge_count,
        )
        return graph

    # -- Reset ---------------------------------------------------------------

    def reset(self) -> None:
        """Reset the importer's internal state."""
        self._imported_nodes.clear()
        self._imported_edges.clear()
        for key in self._stats:
            self._stats[key] = 0

    # -- Internal: node conversion -------------------------------------------

    def _convert_node(self, bh_node: dict[str, Any]) -> PrivilegeNode | None:
        """Convert a BloodHound node to a PrivilegeNode.

        Args:
            bh_node: Serialized BloodHound node dictionary.

        Returns:
            A :class:`PrivilegeNode`, or ``None`` if the node type is
            not mappable.
        """
        labels = bh_node.get("labels", [])
        properties = bh_node.get("properties", {})
        name = properties.get("name", "Unknown")

        if not labels:
            self._stats["nodes_skipped"] += 1
            return None

        primary_label = labels[0] if labels else "Unknown"

        # Determine privilege level and host from node type
        if primary_label == "User":
            priv_level = PrivilegeLevel.USER
            host = self._extract_domain_from_name(name)
            is_da = properties.get("admincount", False)
            if is_da:
                priv_level = PrivilegeLevel.ADMIN
            integrity = IntegrityLevel.MEDIUM

        elif primary_label == "Computer":
            priv_level = PrivilegeLevel.ADMIN
            host = name.split(".")[0] if "." in name else name.rstrip("$")
            is_da = False
            integrity = IntegrityLevel.HIGH

        elif primary_label == "Group":
            # Groups are not directly represented as privilege nodes
            # but we create a synthetic node for path visualization
            priv_level = PrivilegeLevel.USER
            host = self._extract_domain_from_name(name)
            is_da = "DOMAIN ADMINS" in name.upper() or "ENTERPRISE ADMINS" in name.upper()
            if is_da:
                priv_level = PrivilegeLevel.ADMIN
            integrity = IntegrityLevel.MEDIUM

        elif primary_label == "Domain":
            priv_level = PrivilegeLevel.SYSTEM
            host = name
            is_da = False
            integrity = IntegrityLevel.SYSTEM

        elif primary_label in ("GPO", "OU", "Container"):
            # Administrative objects -- represent as metadata
            priv_level = PrivilegeLevel.USER
            host = self._extract_domain_from_name(name)
            is_da = False
            integrity = IntegrityLevel.MEDIUM

        else:
            self._stats["nodes_skipped"] += 1
            return None

        return PrivilegeNode(
            privilege_level=priv_level,
            user_context=name,
            host=host,
            integrity_level=integrity,
            is_domain_admin=is_da,
            metadata={
                "bloodhound_type": primary_label,
                "bloodhound_labels": labels,
                "bloodhound_properties": properties,
                "bloodhound_imported": True,
                "enabled": properties.get("enabled", True),
                "objectid": properties.get("objectid", ""),
            },
        )

    def _convert_relationship(
        self,
        bh_rel: dict[str, Any],
        node_id_map: dict[str, str],
        nodes: list[dict[str, Any]],
    ) -> EscalationEdge | None:
        """Convert a BloodHound relationship to an EscalationEdge.

        Args:
            bh_rel:      Serialized BloodHound relationship.
            node_id_map: Mapping from BH node IDs to Winxploit node IDs.
            nodes:       List of BH nodes for privilege level lookup.

        Returns:
            An :class:`EscalationEdge`, or ``None`` if not mappable.
        """
        rel_type = bh_rel.get("type", "")
        start_id = bh_rel.get("start_node", "")
        end_id = bh_rel.get("end_node", "")

        # Skip MemberOf -- these are implicit group membership edges
        if rel_type == "MemberOf":
            return None

        # Map BH node IDs to Winxploit node IDs
        source_node_id = node_id_map.get(start_id)
        target_node_id = node_id_map.get(end_id)

        if not source_node_id or not target_node_id:
            return None

        # Look up source and target nodes
        source_node = self._imported_nodes.get(source_node_id)
        target_node = self._imported_nodes.get(target_node_id)

        if not source_node or not target_node:
            return None

        # Map to module
        module_name = _RELATIONSHIP_MODULE_MAP.get(rel_type, f"ad/{rel_type.lower()}")
        opsec_cost = _RELATIONSHIP_OPSEC_COST.get(rel_type, 6.0)
        probability = _RELATIONSHIP_PROBABILITY.get(rel_type, 0.5)
        mitre = _RELATIONSHIP_MITRE.get(rel_type, [])

        return EscalationEdge(
            module_name=module_name,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            source_privilege=source_node.privilege_level,
            target_privilege=target_node.privilege_level,
            prerequisites=[],
            success_probability=probability,
            opsec_cost=opsec_cost,
            speed_estimate=30.0,
            reliability="stable",
            mitre_techniques=mitre,
            status=EdgeStatus.AVAILABLE,
            metadata={
                "bloodhound_relationship": rel_type,
                "bloodhound_properties": bh_rel.get("properties", {}),
                "bloodhound_imported": True,
            },
        )

    # -- Internal: utility ---------------------------------------------------

    @staticmethod
    def _extract_domain_from_name(name: str) -> str:
        """Extract domain component from a BloodHound principal name.

        Examples::

            "JDOE@CORP.LOCAL"       --> "CORP.LOCAL"
            "WS01.CORP.LOCAL"       --> "CORP.LOCAL"
            "DOMAIN ADMINS@CORP.LOCAL" --> "CORP.LOCAL"
        """
        if "@" in name:
            return name.split("@")[-1].upper()
        parts = name.split(".")
        if len(parts) > 1:
            return ".".join(parts[1:]).upper()
        return name.upper()
