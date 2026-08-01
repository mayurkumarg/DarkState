"""
Graph write operations.

The previous implementation defined every method twice — the second definition
silently shadowed the first, and the two disagreed about scenario scoping.
This module defines each operation once and writes in batches via UNWIND, so
building a 100-node scenario is a handful of round trips instead of several
hundred.

Scenario isolation is maintained two ways, and both matter:
  * every node carries a `scenario` property, which is what analysis queries
    filter on (indexed, fast);
  * every node is also linked `(:Scenario)-[:CONTAINS]->(node)`, which keeps
    the catalogue query and cascade delete simple.
"""

import json
import logging
from collections.abc import Iterable

from app.db.neo4j import neo4j_client
from app.graph.model import EdgeType, NodeType
from app.parsers.escalation_registry import get_method

logger = logging.getLogger("darkstate.graph.builder")

# Neo4j cannot parameterise labels, so each label gets its own statement.
# Restricting to a known set keeps the interpolation safe.
_NODE_LABELS = {NodeType.USER, NodeType.ROLE, NodeType.RESOURCE}

BATCH_SIZE = 1_000


class GraphBuilder:
    """Writes principals, resources, and relationships into Neo4j."""

    # ── Scenario ──────────────────────────────────────────────────────────────

    def create_scenario(self, scenario: str, metadata: dict | None = None) -> None:
        """
        Create or refresh a scenario node.

        `metadata` carries the account facts that are not graph structure — MFA
        status, access key ages, the password policy — which the findings rules
        need but which have no natural node or edge representation. It is stored
        as JSON on the Scenario node so it travels with the scenario and is
        removed with it.
        """
        neo4j_client.run_write(
            """
            MERGE (s:Scenario {name: $scenario})
            SET s.updated_at = datetime()
            FOREACH (_ IN CASE WHEN $metadata IS NULL THEN [] ELSE [1] END |
                SET s.metadata = $metadata)
            """,
            {"scenario": scenario, "metadata": json.dumps(metadata) if metadata else None},
        )

    def delete_scenario(self, scenario: str) -> dict:
        """
        Remove a scenario and everything it contains.

        Returns the number of nodes deleted so the caller can report whether
        the scenario actually existed.
        """
        rows = neo4j_client.run_write(
            """
            MATCH (n {scenario: $scenario})
            WITH collect(n) AS nodes
            CALL {
                WITH nodes
                UNWIND nodes AS n
                DETACH DELETE n
            }
            RETURN size(nodes) AS deleted
            """,
            {"scenario": scenario},
        )
        deleted = rows[0]["deleted"] if rows else 0

        neo4j_client.run_write(
            "MATCH (s:Scenario {name: $scenario}) DETACH DELETE s", {"scenario": scenario}
        )

        logger.info("Deleted scenario '%s' (%d nodes)", scenario, deleted)
        return {"scenario_name": scenario, "deleted_nodes": deleted}

    # ── Nodes ─────────────────────────────────────────────────────────────────

    def upsert_nodes(self, nodes: Iterable[dict], scenario: str | None = None) -> int:
        """
        Create or update many nodes at once.

        Each entry is {"name", "type", optional "resource_type", "permissions"}.
        """
        by_label: dict[str, list[dict]] = {}
        for node in nodes:
            label = node.get("type")
            if label not in _NODE_LABELS:
                logger.warning("Skipping node with unsupported type %r", label)
                continue
            by_label.setdefault(label, []).append(
                {
                    "name": node["name"],
                    "resource_type": node.get("resource_type"),
                    "permissions": node.get("permissions") or [],
                }
            )

        written = 0
        for label, rows in by_label.items():
            query = f"""
            UNWIND $rows AS row
            MERGE (n:{label} {{name: row.name, scenario: $scenario}})
            SET n.resource_type = coalesce(row.resource_type, n.resource_type)
            FOREACH (_ IN CASE WHEN size(row.permissions) > 0 THEN [1] ELSE [] END |
                SET n.allowed_permissions = row.permissions)
            WITH n
            MATCH (s:Scenario {{name: $scenario}})
            MERGE (s)-[:CONTAINS]->(n)
            """
            for batch in _batched(rows, BATCH_SIZE):
                neo4j_client.run_write(query, {"rows": batch, "scenario": scenario})
                written += len(batch)

        return written

    # ── Relationships ─────────────────────────────────────────────────────────

    def create_assume_edges(self, pairs: Iterable[tuple[str, str]], scenario: str | None) -> int:
        """Create CAN_ASSUME edges in bulk."""
        rows = [{"source": source, "target": target} for source, target in pairs]
        if not rows:
            return 0

        query = """
        UNWIND $rows AS row
        MATCH (a {name: row.source, scenario: $scenario})
        MATCH (b {name: row.target, scenario: $scenario})
        MERGE (a)-[:CAN_ASSUME]->(b)
        """
        for batch in _batched(rows, BATCH_SIZE):
            neo4j_client.run_write(query, {"rows": batch, "scenario": scenario})

        return len(rows)

    def create_escalation_edges(self, edges: Iterable[dict], scenario: str | None) -> int:
        """
        Create CAN_ESCALATE edges in bulk.

        Method metadata is denormalised onto the relationship so path queries
        can explain each hop without a second lookup.
        """
        rows = []
        for edge in edges:
            meta = get_method(edge.get("method_id")) or {}
            rows.append(
                {
                    "source": edge["from"],
                    "target": edge["to"],
                    "method_id": edge.get("method_id"),
                    "method_name": edge.get("method_name") or meta.get("name", "Unknown method"),
                    "permissions": list(edge.get("permissions") or meta.get("permissions", [])),
                    "severity": edge.get("severity") or meta.get("severity", "UNKNOWN"),
                    "effort_score": edge.get("effort_score") or meta.get("effort_score", 3),
                }
            )

        if not rows:
            return 0

        query = """
        UNWIND $rows AS row
        MATCH (a {name: row.source, scenario: $scenario})
        MATCH (b {name: row.target, scenario: $scenario})
        MERGE (a)-[e:CAN_ESCALATE {method_id: row.method_id}]->(b)
        SET e.method_name  = row.method_name,
            e.permissions  = row.permissions,
            e.severity     = row.severity,
            e.effort_score = row.effort_score
        """
        for batch in _batched(rows, BATCH_SIZE):
            neo4j_client.run_write(query, {"rows": batch, "scenario": scenario})

        return len(rows)

    def create_access_edges(self, pairs: Iterable[tuple[str, str]], scenario: str | None) -> int:
        """Create HAS_ACCESS edges from principals to resources in bulk."""
        rows = [{"source": source, "target": target} for source, target in pairs]
        if not rows:
            return 0

        query = """
        UNWIND $rows AS row
        MATCH (a {name: row.source, scenario: $scenario})
        MATCH (b:Resource {name: row.target, scenario: $scenario})
        MERGE (a)-[:HAS_ACCESS]->(b)
        """
        for batch in _batched(rows, BATCH_SIZE):
            neo4j_client.run_write(query, {"rows": batch, "scenario": scenario})

        return len(rows)

    def create_edges(self, relationships: Iterable[dict], scenario: str | None) -> dict:
        """Route a mixed list of relationship dicts to the right bulk writer."""
        assume, escalate, access = [], [], []

        for rel in relationships:
            rel_type = rel.get("type", EdgeType.CAN_ASSUME)
            # A relationship carrying a method_id is an escalation regardless of
            # how the caller labelled it.
            if rel_type == EdgeType.HAS_ACCESS:
                access.append((rel["from"], rel["to"]))
            elif rel_type == EdgeType.CAN_ESCALATE or rel.get("method_id"):
                escalate.append(rel)
            else:
                assume.append((rel["from"], rel["to"]))

        return {
            "can_assume_edges": self.create_assume_edges(assume, scenario),
            "can_escalate_edges": self.create_escalation_edges(escalate, scenario),
            "has_access_edges": self.create_access_edges(access, scenario),
        }

    # ── Maintenance ───────────────────────────────────────────────────────────

    def clear_all(self) -> int:
        """Delete every node and relationship. Returns the remaining count."""
        logger.warning("Clearing the entire graph database")
        neo4j_client.run_write("MATCH (n) DETACH DELETE n")
        rows = neo4j_client.run("MATCH (n) RETURN count(n) AS count")
        return rows[0]["count"] if rows else 0


def _batched(items: list, size: int):
    """Yield successive `size`-length chunks of a list."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


graph_builder = GraphBuilder()
