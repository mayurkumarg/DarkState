"""
Circular trust detection.

Most IAM audit tooling only follows escalation in one direction. DarkState also
looks for *cycles*: RoleA can assume RoleB which can (transitively) assume
RoleA again. Cycles matter because privilege inside one is uniform — an
attacker who reaches any member of the cycle effectively holds all of them, and
remediating a single edge inside the cycle changes nothing.

Algorithm
    Tarjan's strongly connected components via networkx, O(V + E). Any
    component with more than one member is a trust cycle.

Entry points (external identities that can reach a cycle) are found with a
single reverse BFS from the whole component. The previous implementation called
has_path() for every node/member pair, which was O(V^2 (V + E)) and dominated
runtime on any non-trivial graph.
"""

from collections import deque

import networkx as nx

from app.graph.model import AttackGraph, NodeType, is_high_privilege

MAX_ENTRY_POINTS_REPORTED = 10


def _to_networkx(graph: AttackGraph) -> nx.DiGraph:
    directed = nx.DiGraph()
    directed.add_nodes_from(graph.nodes)
    for edge in graph.edges:
        directed.add_edge(edge.source, edge.target, edge_type=edge.type)
    return directed


def _entry_points(graph: AttackGraph, component: set[str]) -> list[str]:
    """External identities that can reach the component, via one reverse BFS."""
    seen = set(component)
    queue = deque(component)

    while queue:
        node = queue.popleft()
        for edge in graph.incoming(node):
            if edge.source not in seen:
                seen.add(edge.source)
                queue.append(edge.source)

    return sorted(seen - component)


def get_trust_loops(graph: AttackGraph) -> dict:
    """Find every circular trust relationship in the scenario."""
    if not graph.edges:
        return _empty("This scenario contains no relationships, so no trust cycles exist.")

    directed = _to_networkx(graph)
    components = [
        component
        for component in nx.strongly_connected_components(directed)
        if len(component) > 1
    ]

    if not components:
        return _empty("No circular trust relationships detected — the IAM graph is acyclic.")

    loops = []
    affected: set[str] = set()

    for component in components:
        members = sorted(component)
        affected.update(members)

        internal = [
            {"from": edge.source, "to": edge.target, "type": edge.type}
            for edge in graph.edges
            if edge.source in component and edge.target in component
        ]

        entries = _entry_points(graph, component)
        has_user = any(graph.node_type(name) == NodeType.USER for name in members)
        has_admin = any(is_high_privilege(name) for name in members)

        # A cycle that already contains a user needs no escalation to enter, and
        # one containing an admin means entering it grants administrative rights.
        if has_user and has_admin:
            risk = "CRITICAL"
        elif has_user or has_admin:
            risk = "HIGH"
        else:
            risk = "MEDIUM"

        loops.append(
            {
                "nodes": members,
                "size": len(members),
                "internal_edges": internal,
                "entry_points": entries[:MAX_ENTRY_POINTS_REPORTED],
                "total_entry_points": len(entries),
                "risk": risk,
                "has_user_node": has_user,
                "has_admin_node": has_admin,
                "explanation": (
                    f"{len(members)} identities form a trust cycle. Reaching any one of "
                    f"them grants control of all {len(members)}."
                ),
            }
        )

    rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
    loops.sort(key=lambda loop: (rank.get(loop["risk"], 0), loop["size"]), reverse=True)

    return {
        "total_loops": len(loops),
        "loops": loops,
        "affected_nodes": sorted(affected),
        "total_affected_nodes": len(affected),
        "risk_level": loops[0]["risk"],
        "message": (
            f"Found {len(loops)} circular trust loop(s) affecting {len(affected)} identity(ies). "
            f"Any identity that reaches a loop member gains control of every member."
        ),
    }


def _empty(message: str) -> dict:
    return {
        "total_loops": 0,
        "loops": [],
        "affected_nodes": [],
        "total_affected_nodes": 0,
        "risk_level": "NONE",
        "message": message,
    }
