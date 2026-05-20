"""
Shadow Admin Discovery via Eigenvector Centrality (PageRank)

Novelty: Standard IAM audits only flag identities with *explicit* admin permissions.
DarkState discovers "shadow admins" — identities that are structurally admin-equivalent
even without a policy that says "AdministratorAccess".

Definition: A shadow admin is any non-admin-labelled node with high eigenvector
centrality in the privilege graph, meaning many high-value nodes depend on it
or can be reached through it.

Why it matters:
  - An attacker who compromises a shadow admin gains the same blast radius
    as compromising the actual admin, but security teams typically don't watch it.
  - Classic example: a "DevOps" role that can pass itself to any EC2 instance
    profile — structurally equivalent to admin, never labelled as such.

Algorithm:
  - Build the directed privilege graph (CAN_ASSUME + CAN_ESCALATE edges)
  - Run networkx eigenvector_centrality() (PageRank variant for directed graphs)
  - Nodes in the top percentile that are NOT named/labelled as admin are shadow admins
"""

import networkx as nx
from app.database.neo4j_connection import neo4j_db

# Keyword set used to identify "official" admin nodes — shadow admins are everything else
ADMIN_KEYWORDS = {"admin", "root", "superadmin", "fullaccess", "power", "privileged"}

# Top-N percentile threshold for shadow admin classification
SHADOW_ADMIN_PERCENTILE = 0.85


def _is_official_admin(name: str, labels: list) -> bool:
    name_lower = name.lower()
    return any(kw in name_lower for kw in ADMIN_KEYWORDS)


def get_shadow_admins(scenario_name: str = None):
    """
    Discover shadow admins via eigenvector centrality on the privilege graph.

    Returns nodes ranked by centrality, with shadow admins (high centrality,
    not labelled as admin) highlighted separately.
    """

    params = {}
    if scenario_name:
        params["scenario_name"] = scenario_name
        filter_clause = "WHERE a.scenario = $scenario_name AND b.scenario = $scenario_name"
    else:
        filter_clause = ""

    query = f"""
    MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
    {filter_clause}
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
            "shadow_admins": [],
            "top_centrality_nodes": [],
            "total_shadow_admins": 0,
            "risk_level": "NONE",
            "message": "No edges found — graph may be empty.",
        }

    G = nx.DiGraph()
    node_labels = {}
    for row in edges:
        src, dst = row["source"], row["target"]
        G.add_edge(src, dst, edge_type=row["edge_type"])
        node_labels[src] = row.get("source_labels") or []
        node_labels[dst] = row.get("target_labels") or []

    if len(G.nodes()) == 0:
        return {
            "shadow_admins": [],
            "top_centrality_nodes": [],
            "total_shadow_admins": 0,
            "risk_level": "NONE",
            "message": "Empty graph.",
        }

    # Eigenvector centrality — falls back to degree centrality if graph doesn't converge
    try:
        centrality = nx.eigenvector_centrality(G, max_iter=1000, tol=1e-6)
    except nx.PowerIterationFailedConvergence:
        centrality = nx.degree_centrality(G)

    # Normalize to 0-100 scale
    max_score = max(centrality.values()) if centrality else 1
    scored_nodes = [
        {
            "name": node,
            "centrality_score": round((score / max_score) * 100, 2),
            "raw_score": score,
            "labels": node_labels.get(node, []),
            "is_official_admin": _is_official_admin(node, node_labels.get(node, [])),
            "in_degree": G.in_degree(node),
            "out_degree": G.out_degree(node),
        }
        for node, score in centrality.items()
    ]

    scored_nodes.sort(key=lambda n: n["centrality_score"], reverse=True)

    # Threshold: top SHADOW_ADMIN_PERCENTILE of centrality scores
    if scored_nodes:
        threshold_idx = max(1, int(len(scored_nodes) * (1 - SHADOW_ADMIN_PERCENTILE)))
        threshold_score = scored_nodes[threshold_idx]["centrality_score"] if threshold_idx < len(scored_nodes) else 0
    else:
        threshold_score = 0

    # Shadow admins = high centrality + NOT an official admin
    shadow_admins = [
        n for n in scored_nodes
        if n["centrality_score"] >= threshold_score
        and not n["is_official_admin"]
        and n["centrality_score"] > 10  # minimum meaningful threshold
    ]

    # Risk level
    if len(shadow_admins) >= 5:
        risk_level = "CRITICAL"
    elif len(shadow_admins) >= 3:
        risk_level = "HIGH"
    elif len(shadow_admins) >= 1:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Clean output — remove raw_score from response
    for n in scored_nodes:
        n.pop("raw_score", None)
    for n in shadow_admins:
        n.pop("raw_score", None)

    return {
        "shadow_admins": shadow_admins,
        "top_centrality_nodes": scored_nodes[:20],  # top 20 for display
        "total_shadow_admins": len(shadow_admins),
        "centrality_threshold": round(threshold_score, 2),
        "risk_level": risk_level,
        "message": (
            f"Found {len(shadow_admins)} shadow admin(s) — "
            f"non-admin-labelled nodes with admin-equivalent structural influence. "
            f"Centrality threshold: {threshold_score:.1f}/100."
        ) if shadow_admins else (
            "No shadow admins detected. All high-centrality nodes are explicitly labelled as admin."
        ),
    }
