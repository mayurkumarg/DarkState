"""
Shadow admin discovery.

A shadow admin is an identity that is administratively powerful in structure
but not in name — nothing about it says "admin", no policy grants
AdministratorAccess, yet a large share of the account's privilege flows through
it. These are exactly the identities defenders forget to monitor.

Method
    Centrality is computed on the *reversed* privilege graph. In the forward
    graph an edge A -> B means "A can become B", so high in-influence marks a
    much-targeted destination (the real admin role). Reversing it measures how
    much an identity can reach, which is the property that actually makes a
    compromised identity dangerous.

    Eigenvector centrality is used because it is recursive: an identity scores
    highly when it reaches other high-scoring identities, not merely many of
    them. Degree centrality is the fallback when power iteration does not
    converge (which happens on graphs with disconnected or purely acyclic
    structure).

Anything scoring in the top band that is *not* already named like an admin is
reported as a shadow admin.
"""

import networkx as nx

from app.graph.model import AttackGraph, is_high_privilege

#: Fraction of the ranking treated as the "high influence" band.
TOP_BAND = 0.15

#: Minimum normalised score before a node is worth reporting at all. Prevents
#: tiny graphs from flagging near-zero-influence nodes as shadow admins.
MIN_SCORE = 10.0


def _centrality(graph: AttackGraph) -> tuple[dict[str, float], str]:
    """Eigenvector centrality on the reversed graph, with a degree fallback."""
    reversed_graph = nx.DiGraph()
    reversed_graph.add_nodes_from(graph.nodes)
    for edge in graph.edges:
        # Reversed: influence flows from what you can reach back to you.
        reversed_graph.add_edge(edge.target, edge.source)

    try:
        return nx.eigenvector_centrality(reversed_graph, max_iter=1000, tol=1e-6), "eigenvector"
    except (nx.PowerIterationFailedConvergence, nx.NetworkXException):
        return nx.degree_centrality(reversed_graph), "degree"


def get_shadow_admins(graph: AttackGraph) -> dict:
    """Rank identities by structural influence and flag the unlabelled ones."""
    if not graph.edges:
        return _empty("This scenario contains no relationships, so influence cannot be ranked.")

    scores, method = _centrality(graph)
    if not scores:
        return _empty("No identities to rank.")

    highest = max(scores.values()) or 1.0

    ranked = [
        {
            "name": name,
            "centrality_score": round((score / highest) * 100, 2),
            "node_type": graph.node_type(name),
            "is_named_admin": is_high_privilege(name),
            "reaches": len(graph.outgoing(name)),
            "reachable_by": len(graph.incoming(name)),
        }
        for name, score in scores.items()
    ]
    ranked.sort(key=lambda entry: (-entry["centrality_score"], entry["name"]))

    # Score at the boundary of the top band — everything at or above it counts
    # as high influence.
    band_index = min(max(1, int(len(ranked) * TOP_BAND)) - 1, len(ranked) - 1)
    threshold = max(ranked[band_index]["centrality_score"], MIN_SCORE)

    shadow_admins = [
        entry
        for entry in ranked
        if entry["centrality_score"] >= threshold and not entry["is_named_admin"]
    ]

    for entry in shadow_admins:
        entry["explanation"] = (
            f"{entry['name']} is not named as an administrative identity, but its "
            f"structural influence ({entry['centrality_score']}/100) puts it in the top "
            f"{int(TOP_BAND * 100)}% of the privilege graph."
        )

    return {
        "shadow_admins": shadow_admins,
        "total_shadow_admins": len(shadow_admins),
        "top_centrality_nodes": ranked[:20],
        "centrality_threshold": round(threshold, 2),
        "centrality_method": method,
        "risk_level": _risk_level(len(shadow_admins)),
        "message": (
            f"Found {len(shadow_admins)} shadow admin(s) — identities with "
            f"admin-equivalent structural influence but no administrative naming. "
            f"Influence threshold: {threshold:.1f}/100."
        )
        if shadow_admins
        else "No shadow admins detected — every high-influence identity is explicitly named as an admin.",
    }


def _risk_level(count: int) -> str:
    if count >= 5:
        return "CRITICAL"
    if count >= 3:
        return "HIGH"
    if count >= 1:
        return "MEDIUM"
    return "LOW"


def _empty(message: str) -> dict:
    return {
        "shadow_admins": [],
        "total_shadow_admins": 0,
        "top_centrality_nodes": [],
        "centrality_threshold": 0.0,
        "centrality_method": "none",
        "risk_level": "NONE",
        "message": message,
    }
