"""
The single place Cypher is written for reads.

Analyses never talk to Neo4j directly — they receive an AttackGraph built here.
Loading a scenario costs three bulk queries regardless of graph size, which
replaces the per-analysis duplicated fetch logic the modules used to carry.

Scenario scoping filters on the indexed `scenario` node property rather than
matching through `(:Scenario)-[:CONTAINS]->()`, because the pattern predicate
forced a relationship scan for every candidate row.
"""

import json
import logging

from app.core.errors import NotFoundError
from app.db.neo4j import neo4j_client
from app.graph.model import AttackGraph, Edge, EdgeType, Node, NodeType
from app.parsers.escalation_registry import CAN_ASSUME_EFFORT, get_method

logger = logging.getLogger("darkstate.graph.repository")

# Guard rails for unscoped (whole-database) loads so a stray request can never
# pull an unbounded result set into memory.
GLOBAL_NODE_LIMIT = 5_000
GLOBAL_EDGE_LIMIT = 20_000


# ── Loaders ───────────────────────────────────────────────────────────────────

def load_graph(scenario: str | None = None) -> AttackGraph:
    """
    Load a complete scenario subgraph into memory.

    Passing None loads the whole database, capped by the global limits above.
    """
    graph = AttackGraph(scenario=scenario)
    params = {"scenario": scenario} if scenario else {}

    # ── Nodes ─────────────────────────────────────────────────────────────────
    if scenario:
        node_query = """
        MATCH (n)
        WHERE n.scenario = $scenario AND NOT n:Scenario
        RETURN n.name AS name, labels(n) AS labels,
               n.resource_type AS resource_type,
               n.allowed_permissions AS permissions
        """
    else:
        node_query = f"""
        MATCH (n)
        WHERE NOT n:Scenario
        RETURN n.name AS name, labels(n) AS labels,
               n.resource_type AS resource_type,
               n.allowed_permissions AS permissions
        LIMIT {GLOBAL_NODE_LIMIT}
        """

    for row in neo4j_client.run(node_query, params):
        name = row.get("name")
        if not name:
            continue
        graph.add_node(
            Node(
                name=name,
                type=_primary_label(row.get("labels") or []),
                resource_type=row.get("resource_type"),
                permissions=tuple(row.get("permissions") or ()),
            )
        )

    # ── Traversable edges (CAN_ASSUME / CAN_ESCALATE) ─────────────────────────
    if scenario:
        edge_query = """
        MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
        WHERE a.scenario = $scenario AND b.scenario = $scenario
        RETURN a.name AS source, b.name AS target, type(r) AS type,
               r.method_id AS method_id, r.method_name AS method_name,
               r.permissions AS permissions, r.severity AS severity,
               r.effort_score AS effort_score
        """
    else:
        edge_query = f"""
        MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
        RETURN a.name AS source, b.name AS target, type(r) AS type,
               r.method_id AS method_id, r.method_name AS method_name,
               r.permissions AS permissions, r.severity AS severity,
               r.effort_score AS effort_score
        LIMIT {GLOBAL_EDGE_LIMIT}
        """

    for row in neo4j_client.run(edge_query, params):
        edge = _row_to_edge(row)
        if edge is not None:
            graph.add_edge(edge)

    # ── Data-plane access edges ───────────────────────────────────────────────
    if scenario:
        access_query = """
        MATCH (a)-[:HAS_ACCESS]->(res:Resource)
        WHERE a.scenario = $scenario AND res.scenario = $scenario
        RETURN a.name AS source, res.name AS target
        """
    else:
        access_query = f"""
        MATCH (a)-[:HAS_ACCESS]->(res:Resource)
        RETURN a.name AS source, res.name AS target
        LIMIT {GLOBAL_EDGE_LIMIT}
        """

    for row in neo4j_client.run(access_query, params):
        if row.get("source") and row.get("target"):
            graph.add_edge(
                Edge(source=row["source"], target=row["target"], type=EdgeType.HAS_ACCESS)
            )

    # Edge endpoints occasionally reference a node the node query missed (a
    # legacy node written without a scenario property). Register them so
    # traversal never hits an unknown name.
    for edge in graph.edges:
        for endpoint in (edge.source, edge.target):
            if endpoint not in graph.nodes:
                graph.add_node(Node(name=endpoint, type=NodeType.ROLE))

    logger.debug("Loaded graph for scenario=%s: %s", scenario, graph.stats())
    return graph


def load_graph_or_404(scenario: str | None) -> AttackGraph:
    """Load a scenario, raising 404 when it holds no data."""
    graph = load_graph(scenario)
    if scenario and graph.is_empty:
        raise NotFoundError(f"Scenario '{scenario}' does not exist or contains no data")
    return graph


def _primary_label(labels: list[str]) -> str:
    """Pick the meaningful label from Neo4j's label list."""
    for candidate in (NodeType.USER, NodeType.ROLE, NodeType.RESOURCE):
        if candidate in labels:
            return candidate
    return NodeType.ROLE


def _row_to_edge(row: dict) -> Edge | None:
    """Convert an edge record into an Edge, filling metadata from the registry."""
    source, target = row.get("source"), row.get("target")
    if not source or not target:
        return None

    edge_type = row.get("type", EdgeType.CAN_ASSUME)

    if edge_type != EdgeType.CAN_ESCALATE:
        return Edge(source=source, target=target, type=edge_type, effort=CAN_ASSUME_EFFORT)

    # Escalation edges store their metadata on the relationship, but fall back
    # to the registry when an older edge was written without it.
    method_id = row.get("method_id")
    meta = get_method(method_id) if method_id is not None else {}

    return Edge(
        source=source,
        target=target,
        type=EdgeType.CAN_ESCALATE,
        effort=row.get("effort_score") or meta.get("effort_score") or 3,
        method_id=method_id,
        method_name=row.get("method_name") or meta.get("name") or "Unknown method",
        permissions=tuple(row.get("permissions") or meta.get("permissions") or ()),
        severity=row.get("severity") or meta.get("severity") or "UNKNOWN",
    )


# ── Scenario catalogue ────────────────────────────────────────────────────────

def list_scenarios() -> list[dict]:
    """Return every scenario with its node and edge counts."""
    query = """
    MATCH (s:Scenario)
    OPTIONAL MATCH (n) WHERE n.scenario = s.name AND NOT n:Scenario
    WITH s, count(DISTINCT n) AS nodes
    OPTIONAL MATCH (a)-[r]->(b)
    WHERE a.scenario = s.name AND b.scenario = s.name
    RETURN s.name AS name, nodes, count(r) AS relationships
    ORDER BY s.name
    """
    return neo4j_client.run(query)


def load_scenario_metadata(scenario: str | None) -> dict:
    """
    Account facts recorded at collection time that are not graph structure.

    Findings rules need MFA status, access key ages, and the password policy —
    none of which are nodes or edges. They are stored as JSON on the Scenario
    node and returned here as a plain dict, empty when absent (a hand-built
    scenario has no such metadata, and every rule tolerates that).
    """
    if not scenario:
        return {}

    rows = neo4j_client.run(
        "MATCH (s:Scenario {name: $scenario}) RETURN s.metadata AS metadata",
        {"scenario": scenario},
    )
    if not rows or not rows[0].get("metadata"):
        return {}

    try:
        return json.loads(rows[0]["metadata"])
    except (json.JSONDecodeError, TypeError):
        logger.warning("Scenario '%s' has unreadable metadata; ignoring it", scenario)
        return {}


def scenario_exists(scenario: str) -> bool:
    rows = neo4j_client.run(
        "MATCH (s:Scenario {name: $scenario}) RETURN count(s) AS count", {"scenario": scenario}
    )
    return bool(rows and rows[0]["count"] > 0)


def get_scenario_detail(scenario: str) -> dict:
    """Return the nodes and relationships of a scenario for display."""
    if not scenario_exists(scenario):
        raise NotFoundError(f"Scenario '{scenario}' not found")

    nodes = neo4j_client.run(
        """
        MATCH (n) WHERE n.scenario = $scenario AND NOT n:Scenario
        RETURN n.name AS name, labels(n) AS labels, n.resource_type AS resource_type
        ORDER BY n.name
        """,
        {"scenario": scenario},
    )

    relationships = neo4j_client.run(
        """
        MATCH (a)-[r]->(b)
        WHERE a.scenario = $scenario AND b.scenario = $scenario
        RETURN a.name AS from, type(r) AS type, b.name AS to,
               r.method_name AS method_name, r.severity AS severity
        ORDER BY a.name, b.name
        """,
        {"scenario": scenario},
    )

    return {"scenario_name": scenario, "nodes": nodes, "relationships": relationships}


def graph_stats(scenario: str | None = None) -> dict:
    """Node/edge counts broken down by type, for the dashboard."""
    if scenario:
        node_rows = neo4j_client.run(
            """
            MATCH (n) WHERE n.scenario = $scenario AND NOT n:Scenario
            RETURN labels(n) AS labels, count(*) AS count
            """,
            {"scenario": scenario},
        )
        edge_rows = neo4j_client.run(
            """
            MATCH (a)-[r]->(b)
            WHERE a.scenario = $scenario AND b.scenario = $scenario
            RETURN type(r) AS type, count(r) AS count
            """,
            {"scenario": scenario},
        )
    else:
        node_rows = neo4j_client.run(
            "MATCH (n) WHERE NOT n:Scenario RETURN labels(n) AS labels, count(*) AS count"
        )
        edge_rows = neo4j_client.run(
            """
            MATCH (a)-[r]->(b)
            WHERE NOT a:Scenario AND NOT b:Scenario
            RETURN type(r) AS type, count(r) AS count
            """
        )

    by_type = {NodeType.USER: 0, NodeType.ROLE: 0, NodeType.RESOURCE: 0}
    for row in node_rows:
        by_type[_primary_label(row.get("labels") or [])] += row["count"]

    by_edge = {EdgeType.CAN_ASSUME: 0, EdgeType.CAN_ESCALATE: 0, EdgeType.HAS_ACCESS: 0}
    for row in edge_rows:
        if row["type"] in by_edge:
            by_edge[row["type"]] += row["count"]

    return {
        "scenario_name": scenario,
        "nodes": sum(by_type.values()),
        "users": by_type[NodeType.USER],
        "roles": by_type[NodeType.ROLE],
        "resources": by_type[NodeType.RESOURCE],
        "edges": sum(by_edge.values()),
        "can_assume_edges": by_edge[EdgeType.CAN_ASSUME],
        "can_escalate_edges": by_edge[EdgeType.CAN_ESCALATE],
        "has_access_edges": by_edge[EdgeType.HAS_ACCESS],
    }


def get_visualisation_graph(scenario: str | None = None, limit: int = 1500) -> dict:
    """
    Return nodes and edges shaped for the frontend graph view.

    Capped at `limit` nodes because the browser renderer cannot usefully draw
    more, and an uncapped response on a large account would be tens of MB.
    """
    graph = load_graph(scenario)

    nodes = [
        {
            "id": node.name,
            "label": node.name,
            "type": node.type,
            "resource_type": node.resource_type,
        }
        for node in list(graph.nodes.values())[:limit]
    ]
    visible = {node["id"] for node in nodes}

    edges = [
        edge.to_dict()
        for edge in graph.edges
        if edge.source in visible and edge.target in visible
    ]
    edges += [
        {"from": source, "to": target, "type": EdgeType.HAS_ACCESS, "effort": 0}
        for source, targets in graph.access.items()
        for target in targets
        if source in visible and target in visible
    ]

    return {
        "scenario_name": scenario,
        "nodes": nodes,
        "edges": edges,
        "truncated": len(graph.nodes) > limit,
        "total_nodes": len(graph.nodes),
    }
