"""
winxploit.integrations.bloodhound - BloodHound Integration Bridge
==================================================================

Phase 6 integration layer connecting Winxploit with BloodHound for
Active Directory attack path analysis and enumeration.

Components:

* :class:`BloodHoundWrapper` -- Python wrapper around BloodHound.py for
  automated data collection, parsing, and JSON export.

* :class:`BloodHoundCollector` -- :class:`BaseModule` wrapper for
  BloodHound data collection with the standard module interface.

* :class:`BloodHoundQueryEngine` -- Cypher query interface for the
  BloodHound Neo4j database with built-in queries for DA paths,
  Kerberoastable users, delegation, DCSync rights, and more.

* :class:`BloodHoundPathImporter` -- Converts BloodHound attack paths
  into Winxploit :class:`PrivilegeNode` / :class:`EscalationEdge`
  objects for integration with the Phase 5 attack graph.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.integrations.bloodhound.collector import BloodHoundCollector
from winxploit.integrations.bloodhound.path_import import BloodHoundPathImporter
from winxploit.integrations.bloodhound.query_engine import (
    BloodHoundQueryEngine,
    QueryResult,
)
from winxploit.integrations.bloodhound.wrapper import (
    VALID_COLLECTION_METHODS,
    BloodHoundData,
    BloodHoundWrapper,
    CollectionConfig,
    CollectionResult,
)

__all__: list[str] = [
    # Wrapper
    "BloodHoundWrapper",
    "BloodHoundData",
    "CollectionConfig",
    "CollectionResult",
    "VALID_COLLECTION_METHODS",
    # Collector module
    "BloodHoundCollector",
    # Query engine
    "BloodHoundQueryEngine",
    "QueryResult",
    # Path importer
    "BloodHoundPathImporter",
]
