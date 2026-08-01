"""
Attack path discovery.

Finds the cheapest privilege escalation route from a starting identity to every
role it can reach, where "cheapest" means lowest total attacker effort.

Effort model
    Each hop carries an effort score. A plain sts:AssumeRole grant is cheap
    (the attacker just calls the API); a multi-permission escalation technique
    is expensive (it needs specific permissions and more steps). Scores come
    from the escalation registry, so the ranking reflects real-world difficulty
    rather than raw hop count — a 2-hop path through a hard technique is
    correctly ranked below a 4-hop path of simple role assumptions.

Algorithm
    Dijkstra over the in-memory graph, O((V + E) log V).
"""

import heapq
from typing import Optional

from app.core.config import settings
from app.graph.model import SEVERITY_RANK, AttackGraph, Edge, EdgeType, NodeType


def _shortest_paths(
    graph: AttackGraph,
    source: str,
    max_depth: int,
) -> dict[str, tuple[int, list[Edge]]]:
    """
    Cheapest-effort path from `source` to every reachable node.

    Returns {node: (total_effort, [edges])}. Paths are simple (no repeated
    node), which is the correct model here: revisiting an identity gains an
    attacker nothing.
    """
    # (effort, tiebreaker, depth, node, path_edges, visited)
    # The tiebreaker keeps heapq from ever comparing the list/frozenset payloads.
    counter = 0
    heap: list[tuple[int, int, int, str, list[Edge], frozenset]] = [
        (0, 0, 0, source, [], frozenset({source}))
    ]
    best: dict[str, int] = {}
    results: dict[str, tuple[int, list[Edge]]] = {}

    while heap:
        effort, _, depth, node, path, visited = heapq.heappop(heap)

        if node in best and best[node] <= effort:
            continue
        best[node] = effort

        if node != source:
            results[node] = (effort, path)

        if depth >= max_depth:
            continue

        for edge in graph.outgoing(node):
            if edge.target in visited:
                continue
            counter += 1
            heapq.heappush(
                heap,
                (
                    effort + edge.effort,
                    counter,
                    depth + 1,
                    edge.target,
                    path + [edge],
                    visited | {edge.target},
                ),
            )

    return results


def _classify_risk(path_edges: list[Edge]) -> str:
    """
    Risk of a single path.

    A path that uses a known escalation technique inherits that technique's
    severity — the attacker gains privilege the environment never intended to
    grant. A path made only of legitimate role assumptions is graded on length,
    since a short chain to a privileged role is still a real exposure.
    """
    severities = [edge.severity for edge in path_edges if edge.is_escalation and edge.severity]

    if severities:
        return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))

    hops = len(path_edges)
    if hops <= 1:
        return "HIGH"
    if hops == 2:
        return "MEDIUM"
    return "LOW"


def _build_path(graph: AttackGraph, target: str, effort: int, edges: list[Edge]) -> dict:
    """Shape one path into an explainable API response object."""
    nodes = [edges[0].source] + [edge.target for edge in edges] if edges else [target]

    return {
        "target": target,
        "target_type": graph.node_type(target),
        "path": nodes,
        "path_string": " -> ".join(nodes),
        "hops": len(edges),
        "effort_score": effort,
        "risk": _classify_risk(edges),
        "uses_escalation": any(edge.is_escalation for edge in edges),
        "steps": [
            {**edge.to_dict(), "explanation": edge.describe()}
            for edge in edges
        ],
    }


def get_attack_paths(
    graph: AttackGraph,
    username: str,
    target_node: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
) -> dict:
    """
    Find privilege escalation paths from `username`.

    When `target_node` is given, only the path to that role is returned;
    otherwise one cheapest path per reachable role is returned, ordered by
    attacker effort so the most likely route appears first.
    """
    if not graph.has_node(username):
        return _empty(username, target_node, page, page_size,
                      f"'{username}' does not exist in this scenario")

    reachable = _shortest_paths(graph, username, settings.max_path_depth)

    if target_node and target_node != "any":
        reachable = {k: v for k, v in reachable.items() if k == target_node}
    else:
        # Resources are endpoints of HAS_ACCESS, not identities an attacker
        # pivots through — report only principals here.
        reachable = {
            name: value
            for name, value in reachable.items()
            if graph.node_type(name) != NodeType.RESOURCE
        }

    if not reachable:
        return _empty(username, target_node, page, page_size)

    paths = [
        _build_path(graph, target, effort, edges)
        for target, (effort, edges) in reachable.items()
    ]
    paths.sort(key=lambda p: (p["effort_score"], p["hops"], p["target"]))

    overall_risk = max(
        (p["risk"] for p in paths), key=lambda r: SEVERITY_RANK.get(r, 0), default="NONE"
    )

    total = len(paths)
    start = (page - 1) * page_size

    return {
        "username": username,
        "paths": paths[start : start + page_size],
        "total_paths": total,
        "risk_level": overall_risk,
        "escalation_paths": sum(1 for p in paths if p["uses_escalation"]),
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


def _empty(
    username: str,
    target_node: Optional[str],
    page: int,
    page_size: int,
    message: Optional[str] = None,
) -> dict:
    destination = target_node or "any role"
    return {
        "username": username,
        "paths": [],
        "total_paths": 0,
        "risk_level": "NONE",
        "escalation_paths": 0,
        "page": page,
        "page_size": page_size,
        "total_pages": 1,
        "message": message or f"No attack paths found from {username} to {destination}",
    }
