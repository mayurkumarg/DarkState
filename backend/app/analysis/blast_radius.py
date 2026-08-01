"""
Blast radius scoring.

Answers: if this identity is compromised, how much of the account goes with it?

The score is 0-100 across three components, each weighted by how hard the
reachable target is to get to — something two cheap hops away contributes far
more than something eight expensive hops away.

    Reach       (0-50)  breadth of identities reachable, weighted by privilege
    Proximity   (0-40)  effort to the nearest administrative identity
    Exposure    (0-10)  data-plane resources reachable through those identities

The previous implementation inferred whether a reachable node was a role from
the labels attached to graph *edges*, so any node that never appeared as an
edge target was silently misclassified. Node types now come from the node
records themselves.
"""

import heapq
from typing import Optional

from app.core.config import settings
from app.graph.model import AttackGraph, NodeType, is_high_privilege

# Weighted reach that corresponds to a full breadth score. Calibrated so a
# mid-size scenario with a handful of privileged roles nearby lands in the
# 30-45 range rather than saturating.
REACH_REFERENCE = 30.0

BREADTH_MAX = 50
PROXIMITY_MAX = 40
EXPOSURE_MAX = 10

HIGH_PRIVILEGE_WEIGHT = 3.0
STANDARD_WEIGHT = 1.0


def _min_effort_map(graph: AttackGraph, source: str, max_depth: int) -> dict[str, int]:
    """Cheapest effort from `source` to every reachable node."""
    counter = 0
    heap: list[tuple[int, int, int, str]] = [(0, 0, 0, source)]
    best: dict[str, int] = {}

    while heap:
        effort, _, depth, node = heapq.heappop(heap)
        if node in best:
            continue
        best[node] = effort

        if depth >= max_depth:
            continue

        for edge in graph.outgoing(node):
            if edge.target not in best:
                counter += 1
                heapq.heappush(heap, (effort + edge.effort, counter, depth + 1, edge.target))

    best.pop(source, None)
    return best


def get_blast_radius(graph: AttackGraph, username: str) -> dict:
    """Compute the blast radius score and its breakdown for one identity."""
    if not graph.has_node(username):
        return _empty(username, f"'{username}' does not exist in this scenario")

    reachable = _min_effort_map(graph, username, settings.max_path_depth)

    if not reachable:
        return _empty(username)

    principals = {
        name: effort
        for name, effort in reachable.items()
        if graph.node_type(name) != NodeType.RESOURCE
    }

    # A resource is exposed at the cost of the cheapest principal that can
    # reach it — including the compromised identity's own direct access.
    exposed: dict[str, int] = {}
    for principal, effort in list(principals.items()) + [(username, 0)]:
        for resource in graph.access.get(principal, ()):
            if resource not in exposed or exposed[resource] > effort:
                exposed[resource] = effort

    # ── Reach ─────────────────────────────────────────────────────────────────
    weighted_reach = sum(
        (HIGH_PRIVILEGE_WEIGHT if is_high_privilege(name) else STANDARD_WEIGHT) / max(effort, 1)
        for name, effort in principals.items()
    )
    breadth = min(int((weighted_reach / REACH_REFERENCE) * BREADTH_MAX), BREADTH_MAX)

    # ── Proximity ─────────────────────────────────────────────────────────────
    privileged = {name: effort for name, effort in principals.items() if is_high_privilege(name)}

    if privileged:
        nearest_effort = min(privileged.values())
        nearest_role = min(privileged, key=lambda name: (privileged[name], name))
        # Full marks when an admin is one cheap hop away, decaying by 5 per
        # additional unit of effort and never falling below 5 while a path exists.
        proximity = max(5, PROXIMITY_MAX - (nearest_effort - 1) * 5)
    else:
        nearest_effort = None
        nearest_role = None
        proximity = 0

    # ── Exposure ──────────────────────────────────────────────────────────────
    weighted_exposure = sum(1.0 / max(effort, 1) for effort in exposed.values())
    exposure = min(int(weighted_exposure * 2), EXPOSURE_MAX)

    score = min(breadth + proximity + exposure, 100)

    return {
        "identity": username,
        "identity_type": graph.node_type(username),
        "blast_radius_score": score,
        "risk_level": _risk_level(score),
        "reachable_roles": sorted(principals),
        "reachable_resources": sorted(exposed),
        "total_reachable_nodes": len(principals) + len(exposed),
        "closest_highpriv_role": nearest_role,
        "min_effort_to_highpriv": nearest_effort,
        "score_breakdown": {
            "breadth_score": breadth,
            "proximity_score": proximity,
            "resource_score": exposure,
            "weighted_reach_raw": round(weighted_reach, 2),
        },
        "explanation": _explain(username, score, principals, exposed, nearest_role, nearest_effort),
    }


def _risk_level(score: int) -> str:
    if score > 70:
        return "CRITICAL"
    if score > 50:
        return "HIGH"
    if score > 25:
        return "MEDIUM"
    return "LOW"


def _explain(
    username: str,
    score: int,
    principals: dict,
    exposed: dict,
    nearest_role: Optional[str],
    nearest_effort: Optional[int],
) -> str:
    parts = [
        f"Compromising {username} exposes {len(principals)} identity(ies) "
        f"and {len(exposed)} resource(s)."
    ]
    if nearest_role:
        parts.append(
            f"The nearest administrative identity is {nearest_role}, "
            f"reachable at effort {nearest_effort}."
        )
    else:
        parts.append("No administrative identity is reachable from here.")
    parts.append(f"Overall blast radius score: {score}/100 ({_risk_level(score)}).")
    return " ".join(parts)


def _empty(username: str, message: Optional[str] = None) -> dict:
    return {
        "identity": username,
        "identity_type": NodeType.USER,
        "blast_radius_score": 0,
        "risk_level": "LOW",
        "reachable_roles": [],
        "reachable_resources": [],
        "total_reachable_nodes": 0,
        "closest_highpriv_role": None,
        "min_effort_to_highpriv": None,
        "score_breakdown": {
            "breadth_score": 0,
            "proximity_score": 0,
            "resource_score": 0,
            "weighted_reach_raw": 0.0,
        },
        "explanation": message or f"{username} cannot reach any other identity or resource.",
    }
