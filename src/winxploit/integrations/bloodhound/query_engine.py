"""
winxploit.integrations.bloodhound.query_engine - BloodHound Neo4j Query Engine
================================================================================

Provides a Cypher query interface for the BloodHound Neo4j database,
with built-in queries for common Active Directory attack path analysis.

The :class:`BloodHoundQueryEngine` connects to a Neo4j database
(populated by BloodHound data ingestion) and executes Cypher queries
for:

- Shortest paths to Domain Admin.
- Kerberoastable users with paths to DA.
- AS-REP roastable users.
- Unconstrained delegation computers.
- DCSync rights.
- Custom Cypher queries.

**Usage**::

    from winxploit.integrations.bloodhound.query_engine import BloodHoundQueryEngine

    engine = BloodHoundQueryEngine(
        uri="bolt://localhost:7687",
        username="neo4j",
        password="bloodhound",
    )

    paths = engine.shortest_path_to_da("JDOE@CORP.LOCAL")
    kerberoastable = engine.kerberoastable_with_path_to_da()
    engine.close()

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_NEO4J_URI = "bolt://localhost:7687"
_DEFAULT_NEO4J_USER = "neo4j"
_DEFAULT_NEO4J_PASSWORD = "bloodhound"

# ---------------------------------------------------------------------------
# Built-in Cypher queries
# ---------------------------------------------------------------------------

_QUERY_SHORTEST_PATH_TO_DA = """
MATCH (source:{source_type} {{name: $source_name}})
MATCH (target:Group {{name: $target_group}})
MATCH p = shortestPath((source)-[*1..]->(target))
RETURN p
"""

_QUERY_KERBEROASTABLE_WITH_PATH = """
MATCH (u:User {{hasspn: true, enabled: true}})
MATCH (g:Group {{name: $da_group}})
MATCH p = shortestPath((u)-[*1..]->(g))
WHERE length(p) > 0
RETURN u.name AS user, u.serviceprincipalnames AS spns,
       length(p) AS path_length, p
ORDER BY path_length ASC
"""

_QUERY_ASREP_ROASTABLE = """
MATCH (u:User {{dontreqpreauth: true, enabled: true}})
RETURN u.name AS user, u.displayname AS display_name,
       u.description AS description, u.pwdlastset AS pwd_last_set
ORDER BY u.name
"""

_QUERY_UNCONSTRAINED_DELEGATION = """
MATCH (c:Computer {{unconstraineddelegation: true, enabled: true}})
WHERE NOT c.name STARTS WITH 'DC'
RETURN c.name AS computer, c.operatingsystem AS os,
       c.description AS description
ORDER BY c.name
"""

_QUERY_DCSYNC_RIGHTS = """
MATCH p = (n)-[:MemberOf|GetChanges*1..]->(d:Domain)
MATCH p2 = (n)-[:MemberOf|GetChangesAll*1..]->(d)
WHERE NOT n.name STARTS WITH 'DOMAIN CONTROLLERS'
  AND NOT n.name STARTS WITH 'ENTERPRISE DOMAIN CONTROLLERS'
RETURN DISTINCT n.name AS principal, n.objectid AS sid,
       labels(n) AS type
ORDER BY n.name
"""

_QUERY_SHORTEST_FROM_OWNED = """
MATCH (source {{owned: true}})
MATCH (target:{target_type} {{name: $target_name}})
MATCH p = shortestPath((source)-[*1..]->(target))
WHERE length(p) > 0
RETURN source.name AS owned_principal, length(p) AS path_length, p
ORDER BY path_length ASC
"""

_QUERY_ALL_DOMAIN_ADMINS = """
MATCH (g:Group {{name: $da_group}})
MATCH (u)-[:MemberOf*1..]->(g)
RETURN DISTINCT u.name AS member, labels(u) AS type,
       u.enabled AS enabled, u.admincount AS admin_count
ORDER BY u.name
"""

_QUERY_HIGH_VALUE_TARGETS = """
MATCH (n {{highvalue: true}})
RETURN n.name AS name, labels(n) AS type,
       n.description AS description
ORDER BY labels(n), n.name
"""

_QUERY_COMPUTERS_WITH_SESSIONS = """
MATCH (c:Computer)-[:HasSession]->(u:User)
RETURN c.name AS computer, collect(u.name) AS logged_on_users,
       count(u) AS session_count
ORDER BY session_count DESC
LIMIT $limit
"""

_QUERY_CONSTRAINED_DELEGATION = """
MATCH (n)-[:AllowedToDelegate]->(t)
RETURN n.name AS source, labels(n) AS source_type,
       t.name AS target, labels(t) AS target_type,
       n.allowedtodelegate AS allowed_spns
ORDER BY n.name
"""

_QUERY_GPO_CONTROLLERS = """
MATCH (n)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns]->(g:GPO)
RETURN g.name AS gpo, n.name AS controller,
       type(r) AS permission, labels(n) AS controller_type
ORDER BY g.name, n.name
"""

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class QueryResult:
    """Result of a Cypher query execution.

    Attributes:
        success:     Whether the query executed successfully.
        records:     List of result records (dicts).
        paths:       List of path objects (for path queries).
        count:       Total number of records returned.
        query:       The executed Cypher query.
        parameters:  Query parameters used.
        error:       Error message if query failed.
    """

    success: bool = False
    records: list[dict[str, Any]] = field(default_factory=list)
    paths: list[dict[str, Any]] = field(default_factory=list)
    count: int = 0
    query: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    error: str = ""


# ---------------------------------------------------------------------------
# BloodHoundQueryEngine
# ---------------------------------------------------------------------------


class BloodHoundQueryEngine:
    """Query engine for the BloodHound Neo4j database.

    Connects to a Neo4j instance and provides both built-in and custom
    Cypher query capabilities for Active Directory attack path analysis.

    Example::

        engine = BloodHoundQueryEngine(
            uri="bolt://localhost:7687",
            username="neo4j",
            password="bloodhound",
        )

        # Built-in queries
        paths = engine.shortest_path_to_da("JDOE@CORP.LOCAL")
        kerberoastable = engine.kerberoastable_with_path_to_da()

        # Custom query
        result = engine.execute_query(
            "MATCH (n:User {enabled: true}) RETURN count(n) AS count"
        )

        engine.close()
    """

    def __init__(
        self,
        uri: str = _DEFAULT_NEO4J_URI,
        username: str = _DEFAULT_NEO4J_USER,
        password: str = _DEFAULT_NEO4J_PASSWORD,
        database: str = "neo4j",
    ) -> None:
        self._uri = uri
        self._username = username
        self._password = password
        self._database = database
        self._driver: Any = None
        self._connected = False

    # -- Connection management -----------------------------------------------

    def connect(self) -> bool:
        """Establish a connection to the Neo4j database.

        Returns:
            ``True`` if connection succeeded.
        """
        try:
            from neo4j import GraphDatabase  # type: ignore[import-untyped]

            self._driver = GraphDatabase.driver(
                self._uri,
                auth=(self._username, self._password),
            )
            # Verify connectivity
            self._driver.verify_connectivity()
            self._connected = True
            logger.info("Connected to Neo4j at %s", self._uri)
            return True
        except ImportError:
            logger.error(
                "neo4j Python driver not installed. "
                "Install with: pip install neo4j"
            )
            return False
        except Exception as exc:
            logger.error("Failed to connect to Neo4j: %s", exc)
            self._connected = False
            return False

    def close(self) -> None:
        """Close the Neo4j connection."""
        if self._driver:
            with contextlib.suppress(Exception):
                self._driver.close()
            self._driver = None
        self._connected = False
        logger.info("Neo4j connection closed")

    @property
    def is_connected(self) -> bool:
        """Whether the engine is connected to Neo4j."""
        return self._connected

    def _ensure_connected(self) -> bool:
        """Ensure a connection exists, attempting to connect if needed."""
        if self._connected and self._driver:
            return True
        return self.connect()

    # -- Query execution -----------------------------------------------------

    def execute_query(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
    ) -> QueryResult:
        """Execute a custom Cypher query.

        Args:
            query:      Cypher query string.
            parameters: Optional query parameters.

        Returns:
            A :class:`QueryResult` with the outcome.
        """
        if not self._ensure_connected():
            return QueryResult(
                success=False,
                query=query,
                parameters=parameters or {},
                error="Not connected to Neo4j",
            )

        params = parameters or {}

        try:
            with self._driver.session(database=self._database) as session:
                result = session.run(query, params)
                records: list[dict[str, Any]] = []
                paths: list[dict[str, Any]] = []

                for record in result:
                    record_dict = dict(record)
                    records.append(record_dict)

                    # Extract paths if present
                    for key, value in record_dict.items():
                        if hasattr(value, "nodes") and hasattr(value, "relationships"):
                            paths.append(self._serialize_path(value))

                return QueryResult(
                    success=True,
                    records=records,
                    paths=paths,
                    count=len(records),
                    query=query,
                    parameters=params,
                )

        except Exception as exc:
            logger.error("Query failed: %s", exc)
            return QueryResult(
                success=False,
                query=query,
                parameters=params,
                error=str(exc),
            )

    # -- Built-in queries ----------------------------------------------------

    def shortest_path_to_da(
        self,
        source_user: str,
        da_group: str | None = None,
    ) -> QueryResult:
        """Find the shortest path from a user to Domain Admins.

        Args:
            source_user:  Source principal name (e.g. ``"JDOE@CORP.LOCAL"``).
            da_group:     Domain Admins group name (auto-detected if None).

        Returns:
            A :class:`QueryResult` containing the shortest path(s).
        """
        if da_group is None:
            da_group = self._detect_da_group(source_user)

        # Determine source type (User or Computer)
        source_type = "Computer" if source_user.rstrip("$").endswith("$") else "User"

        query = _QUERY_SHORTEST_PATH_TO_DA.format(source_type=source_type)
        return self.execute_query(
            query,
            {"source_name": source_user.upper(), "target_group": da_group},
        )

    def kerberoastable_with_path_to_da(
        self,
        da_group: str = "DOMAIN ADMINS@CORP.LOCAL",
    ) -> QueryResult:
        """Find Kerberoastable users that have a path to Domain Admins.

        Args:
            da_group: Domain Admins group name.

        Returns:
            A :class:`QueryResult` with Kerberoastable users and their paths.
        """
        return self.execute_query(
            _QUERY_KERBEROASTABLE_WITH_PATH,
            {"da_group": da_group},
        )

    def asrep_roastable_users(self) -> QueryResult:
        """Find users that don't require Kerberos pre-authentication.

        Returns:
            A :class:`QueryResult` with AS-REP roastable users.
        """
        return self.execute_query(_QUERY_ASREP_ROASTABLE)

    def unconstrained_delegation_computers(self) -> QueryResult:
        """Find computers with unconstrained delegation (excluding DCs).

        Returns:
            A :class:`QueryResult` with unconstrained delegation computers.
        """
        return self.execute_query(_QUERY_UNCONSTRAINED_DELEGATION)

    def dcsync_rights_users(self) -> QueryResult:
        """Find principals with DCSync replication rights.

        Returns:
            A :class:`QueryResult` with DCSync-capable principals.
        """
        return self.execute_query(_QUERY_DCSYNC_RIGHTS)

    def shortest_from_owned(
        self,
        owned_users: list[str] | None = None,
        target: str = "",
    ) -> QueryResult:
        """Find shortest paths from owned principals to a target.

        If ``owned_users`` is provided, marks those users as owned first.

        Args:
            owned_users: List of owned principal names to mark.
            target:      Target principal name.

        Returns:
            A :class:`QueryResult` with paths from owned principals.
        """
        # Mark users as owned if list provided
        if owned_users:
            for user in owned_users:
                self.execute_query(
                    "MATCH (n {name: $name}) SET n.owned = true RETURN n.name",
                    {"name": user.upper()},
                )

        # Determine target type
        target_type = "Group" if "ADMIN" in target.upper() else "User"

        query = _QUERY_SHORTEST_FROM_OWNED.format(target_type=target_type)
        return self.execute_query(
            query,
            {"target_name": target.upper()},
        )

    def all_domain_admins(
        self,
        da_group: str = "DOMAIN ADMINS@CORP.LOCAL",
    ) -> QueryResult:
        """List all members of the Domain Admins group (recursive).

        Args:
            da_group: Domain Admins group name.

        Returns:
            A :class:`QueryResult` with all DA members.
        """
        return self.execute_query(
            _QUERY_ALL_DOMAIN_ADMINS,
            {"da_group": da_group},
        )

    def high_value_targets(self) -> QueryResult:
        """Find all objects marked as high-value targets.

        Returns:
            A :class:`QueryResult` with high-value targets.
        """
        return self.execute_query(_QUERY_HIGH_VALUE_TARGETS)

    def computers_with_sessions(self, limit: int = 50) -> QueryResult:
        """Find computers with active sessions, sorted by count.

        Args:
            limit: Maximum number of results.

        Returns:
            A :class:`QueryResult` with computers and their sessions.
        """
        return self.execute_query(
            _QUERY_COMPUTERS_WITH_SESSIONS,
            {"limit": limit},
        )

    def constrained_delegation(self) -> QueryResult:
        """Find constrained delegation relationships.

        Returns:
            A :class:`QueryResult` with constrained delegation paths.
        """
        return self.execute_query(_QUERY_CONSTRAINED_DELEGATION)

    def gpo_controllers(self) -> QueryResult:
        """Find principals that can modify GPOs.

        Returns:
            A :class:`QueryResult` with GPO controllers.
        """
        return self.execute_query(_QUERY_GPO_CONTROLLERS)

    # -- Mark operations -----------------------------------------------------

    def mark_owned(self, principal_name: str) -> bool:
        """Mark a principal as owned in the database.

        Args:
            principal_name: The name of the principal to mark.

        Returns:
            ``True`` if the operation succeeded.
        """
        result = self.execute_query(
            "MATCH (n {name: $name}) SET n.owned = true RETURN n.name",
            {"name": principal_name.upper()},
        )
        return result.success and result.count > 0

    def mark_high_value(self, principal_name: str) -> bool:
        """Mark a principal as a high-value target.

        Args:
            principal_name: The name of the principal to mark.

        Returns:
            ``True`` if the operation succeeded.
        """
        result = self.execute_query(
            "MATCH (n {name: $name}) SET n.highvalue = true RETURN n.name",
            {"name": principal_name.upper()},
        )
        return result.success and result.count > 0

    # -- Internal helpers ----------------------------------------------------

    def _detect_da_group(self, source_user: str) -> str:
        """Auto-detect the Domain Admins group name from the source user's domain."""
        if "@" in source_user:
            domain = source_user.split("@")[1].upper()
            return f"DOMAIN ADMINS@{domain}"
        return "DOMAIN ADMINS@CORP.LOCAL"

    @staticmethod
    def _serialize_path(path: Any) -> dict[str, Any]:
        """Serialize a Neo4j Path object to a dictionary."""
        nodes: list[dict[str, Any]] = []
        relationships: list[dict[str, Any]] = []

        try:
            for node in path.nodes:
                node_data: dict[str, Any] = {
                    "id": node.element_id if hasattr(node, "element_id") else str(node.id),
                    "labels": list(node.labels),
                    "properties": dict(node),
                }
                nodes.append(node_data)

            for rel in path.relationships:
                rel_data: dict[str, Any] = {
                    "id": rel.element_id if hasattr(rel, "element_id") else str(rel.id),
                    "type": rel.type,
                    "start_node": (
                        rel.start_node.element_id
                        if hasattr(rel.start_node, "element_id")
                        else str(rel.start_node.id)
                    ),
                    "end_node": (
                        rel.end_node.element_id
                        if hasattr(rel.end_node, "element_id")
                        else str(rel.end_node.id)
                    ),
                    "properties": dict(rel),
                }
                relationships.append(rel_data)
        except Exception as exc:
            logger.debug("Path serialization error: %s", exc)

        return {
            "nodes": nodes,
            "relationships": relationships,
            "length": len(relationships),
        }

    def __enter__(self) -> BloodHoundQueryEngine:
        self.connect()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        status = "connected" if self._connected else "disconnected"
        return f"<BloodHoundQueryEngine uri={self._uri!r} status={status}>"
