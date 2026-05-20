"""
Circular Trust Loop Detection via Strongly Connected Components (SCC)

Novelty: Standard IAM audit tools only check one-directional escalation paths.
DarkState detects *circular* trust relationships — cycles in the IAM graph where
Role A trusts Role B which (directly or transitively) trusts Role A back.

Why it matters:
  - Circular trust creates privilege amplification: an attacker who compromises
    any node in the cycle gains access to all nodes in the cycle.
  - It also indicates policy misconfiguration — IAM roles should not form
    trust cycles in a well-designed environment.

Algorithm: Kosaraju / Tarjan via networkx strongly_connected_components().
Runs on the in-memory graph built from a Cypher edge query — no Neo4j GDS plugin needed.
"""

import networkx as nx
from app.database.neo4j_connection import neo4j_db


def get_trust_loops(scenario_name: str = None):
    """
    Find all strongly connected components (size > 1) in the IAM privilege graph.

    A SCC with size > 1 means there is a cycle:
      e.g. RoleA → RoleB → RoleC → RoleA
    Any identity that can reach ANY node in the cycle effectively controls
    ALL nodes in the cycle.
    """

    params = {}
    if scenario_name:
        params["scenario_name"] = scenario_name
        sc_match      = "MATCH (sc:Scenario {name: $scenario_name})"
        scope_where   = "WHERE (sc)-[:CONTAINS]->(a) AND (sc)-[:CONTAINS]->(b)"
    else:
        sc_match    = ""
        scope_where = ""

    query = f"""
    {sc_match}
    MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
    {scope_where}
    RETURN
        a.name AS source,
        b.name AS target,
        type(r) AS edge_type,
        labels(a) AS source_labels,
        labels(b) AS target_labels
    """

    edges = neo4j_db.run_query(query, params)

    if not edges:
        return {
            "total_loops": 0,
            "loops": [],
            "affected_nodes": [],
            "risk_level": "NONE",
            "message": "No edges found — graph may be empty for this scenario.",
        }

    # Build directed graph
    G = nx.DiGraph()
    node_labels = {}
    for row in edges:
        src, dst = row["source"], row["target"]
        G.add_edge(src, dst, edge_type=row["edge_type"])
        node_labels[src] = row["source_labels"] or []
        node_labels[dst] = row["target_labels"] or []

    # Find all SCCs — components with more than one node are cycles
    sccs = list(nx.strongly_connected_components(G))
    cycles = [scc for scc in sccs if len(scc) > 1]

    if not cycles:
        return {
            "total_loops": 0,
            "loops": [],
            "affected_nodes": [],
            "risk_level": "NONE",
            "message": "No circular trust relationships detected. IAM graph is acyclic.",
        }

    loops = []
    all_affected = set()

    for scc in cycles:
        nodes = sorted(scc)
        all_affected.update(nodes)

        # Build the subgraph for this SCC to find internal edges
        subgraph = G.subgraph(scc)
        internal_edges = [
            {"from": u, "to": v, "edge_type": d["edge_type"]}
            for u, v, d in subgraph.edges(data=True)
        ]

        # Find external nodes that can reach this cycle (entry points)
        entry_points = []
        for node in G.nodes():
            if node not in scc:
                if any(nx.has_path(G, node, cycle_node) for cycle_node in scc):
                    entry_points.append(node)

        # Classify risk: cycle containing a User is worse than pure Role cycle
        has_user = any("User" in node_labels.get(n, []) for n in nodes)
        has_admin = any(
            "admin" in n.lower() or "root" in n.lower() or "super" in n.lower()
            for n in nodes
        )

        if has_user and has_admin:
            risk = "CRITICAL"
        elif has_user or has_admin:
            risk = "HIGH"
        else:
            risk = "MEDIUM"

        loops.append({
            "nodes": nodes,
            "size": len(nodes),
            "internal_edges": internal_edges,
            "entry_points": entry_points[:10],  # cap at 10 for readability
            "risk": risk,
            "has_user_node": has_user,
            "has_admin_node": has_admin,
        })

    # Sort by risk then size
    risk_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
    loops.sort(key=lambda l: (risk_rank.get(l["risk"], 0), l["size"]), reverse=True)

    # Overall risk = worst loop
    overall_risk = loops[0]["risk"] if loops else "NONE"

    return {
        "total_loops": len(loops),
        "loops": loops,
        "affected_nodes": sorted(all_affected),
        "total_affected_nodes": len(all_affected),
        "risk_level": overall_risk,
        "message": (
            f"Found {len(loops)} circular trust loop(s) affecting "
            f"{len(all_affected)} node(s). Any identity reaching a loop node "
            f"gains control of all nodes in that loop."
        ),
    }
