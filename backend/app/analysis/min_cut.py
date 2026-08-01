"""
Minimum-cost remediation cut.

Answers: what is the smallest, cheapest set of IAM changes that severs every
path from every user to a target role?

Why max-flow rather than greedy set cover
    Greedy path-covering is an O(ln n) approximation — on a few hundred paths
    it routinely recommends eight changes where five would do. By the max-flow
    min-cut theorem, treating remediation cost as edge capacity makes the
    minimum cut provably the cheapest possible fix. Edmonds-Karp gives that
    exactly in O(V E^2).

Cost model (edge capacity)
    CAN_ESCALATE -> 1   revoke one over-permissive IAM action; low blast radius
    CAN_ASSUME   -> 3   rewrite a trust policy; needs coordination with whoever
                        legitimately relies on that role assumption

A virtual super-source with infinite-capacity edges to every user turns the
multi-source problem into one single-source solve.
"""

import copy
from collections import defaultdict, deque
from typing import Optional

from app.graph.model import AttackGraph, EdgeType
from app.parsers.escalation_registry import get_method

SUPER_SOURCE = "__super_source__"
INFINITY = float("inf")

ESCALATE_COST = 1
ASSUME_COST = 3


# ── Edmonds-Karp ──────────────────────────────────────────────────────────────

def _augmenting_path(capacity, adjacency, source, sink, parent) -> bool:
    """BFS for a shortest augmenting path in the residual graph."""
    visited = {source}
    queue = deque([source])

    while queue:
        node = queue.popleft()
        for neighbour in adjacency[node]:
            if neighbour not in visited and capacity[node][neighbour] > 0:
                visited.add(neighbour)
                parent[neighbour] = node
                if neighbour == sink:
                    return True
                queue.append(neighbour)

    return False


def _max_flow(capacity, adjacency, source, sink) -> float:
    """Run Edmonds-Karp, mutating `capacity` into the residual graph."""
    total = 0.0

    while True:
        parent: dict[str, str] = {}
        if not _augmenting_path(capacity, adjacency, source, sink, parent):
            return total

        # Bottleneck along the path
        bottleneck = INFINITY
        node = sink
        while node != source:
            bottleneck = min(bottleneck, capacity[parent[node]][node])
            node = parent[node]

        # Push flow and open the reverse channel
        node = sink
        while node != source:
            previous = parent[node]
            capacity[previous][node] -= bottleneck
            capacity[node][previous] += bottleneck
            node = previous

        total += bottleneck


def _residual_reachable(capacity, adjacency, source) -> set[str]:
    """Nodes still reachable from the source once flow is saturated."""
    seen = {source}
    queue = deque([source])

    while queue:
        node = queue.popleft()
        for neighbour in adjacency[node]:
            if neighbour not in seen and capacity[node][neighbour] > 0:
                seen.add(neighbour)
                queue.append(neighbour)

    return seen


def _build_capacity_network(graph: AttackGraph, users: list[str]):
    """
    Build the flow network.

    Antiparallel edges (A->B and B->A both present) are split through a virtual
    middle node. Without the split, the residual channel opened for A->B is
    indistinguishable from the real forward capacity of B->A, which inflates
    flow and yields a cut that is both wrong and too expensive.
    """
    capacity: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    adjacency: dict[str, set[str]] = defaultdict(set)
    #: virtual node -> the real edge it stands in for
    virtual: dict[str, tuple[str, str]] = {}

    for user in users:
        capacity[SUPER_SOURCE][user] = INFINITY
        adjacency[SUPER_SOURCE].add(user)
        adjacency[user].add(SUPER_SOURCE)

    present = {(edge.source, edge.target) for edge in graph.edges}

    for edge in graph.edges:
        cost = ESCALATE_COST if edge.is_escalation else ASSUME_COST

        if (edge.target, edge.source) in present:
            midpoint = f"__mid__{edge.source}__{edge.target}__"
            virtual[midpoint] = (edge.source, edge.target)
            capacity[edge.source][midpoint] += cost
            capacity[midpoint][edge.target] += cost
            adjacency[edge.source].add(midpoint)
            adjacency[midpoint].add(edge.source)
            adjacency[midpoint].add(edge.target)
            adjacency[edge.target].add(midpoint)
        else:
            capacity[edge.source][edge.target] += cost
            adjacency[edge.source].add(edge.target)
            adjacency[edge.target].add(edge.source)  # residual channel

    return capacity, adjacency, virtual


def _cut_edges(original, residual, adjacency, virtual) -> list[tuple[str, str]]:
    """Edges crossing from the source side to the sink side of the residual graph."""
    source_side = _residual_reachable(residual, adjacency, SUPER_SOURCE)
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for node in source_side:
        for neighbour in adjacency[node]:
            if neighbour in source_side or original[node][neighbour] <= 0:
                continue

            # Map a cut on a split edge back to the real relationship
            real = virtual.get(neighbour) or virtual.get(node) or (node, neighbour)
            if real not in seen and SUPER_SOURCE not in real:
                seen.add(real)
                found.append(real)

    return found


# ── Remediation guidance ──────────────────────────────────────────────────────

def _trust_policy_fix(source: str, target: str) -> str:
    return (
        f"aws iam update-assume-role-policy --role-name {target} "
        f"--policy-document file://trust-policy.json  "
        f"# remove the {source} principal from {target}'s trust policy"
    )


def _annotate(graph: AttackGraph, pairs: list[tuple[str, str]]) -> list[dict]:
    """Attach IAM metadata and a concrete remediation command to each cut edge."""
    lookup = {(edge.source, edge.target): edge for edge in graph.edges}
    annotated = []

    for source, target in pairs:
        edge = lookup.get((source, target))
        if edge is None:
            continue

        entry = {
            "from": source,
            "to": target,
            "relationship": edge.type,
            "cut_cost": ESCALATE_COST if edge.is_escalation else ASSUME_COST,
        }

        if edge.is_escalation:
            meta = get_method(edge.method_id) or {}
            permissions = list(edge.permissions) or meta.get("permissions", [])
            entry.update(
                {
                    "method_id": edge.method_id,
                    "method_name": edge.method_name,
                    "permissions": permissions,
                    "severity": edge.severity,
                    "aws_fix": meta.get("aws_fix")
                    or f"Revoke {', '.join(permissions) or 'the escalation permissions'} from {source}",
                }
            )
        else:
            entry["aws_fix"] = _trust_policy_fix(source, target)

        annotated.append(entry)

    return annotated


# ── Public API ────────────────────────────────────────────────────────────────

def get_minimum_cut(graph: AttackGraph, target: str = "AdminRole") -> dict:
    """Compute the minimum-cost edge cut isolating `target` from every user."""
    if not graph.has_node(target):
        return _empty(target, f"Role '{target}' was not found in this scenario.")

    users = graph.users
    if not users:
        return _empty(target, "This scenario contains no users, so there is nothing to cut.")

    if not graph.edges:
        return _empty(target, "This scenario contains no relationships. Nothing to cut.")

    exposed_users = [user for user in users if graph.can_reach(user, target)]
    if not exposed_users:
        return _empty(target, f"No user can currently reach {target}. No remediation needed.")

    original, adjacency, virtual = _build_capacity_network(graph, users)
    residual = copy.deepcopy(original)

    _max_flow(residual, adjacency, SUPER_SOURCE, target)
    cut = _annotate(graph, _cut_edges(original, residual, adjacency, virtual))

    escalation_cuts = [entry for entry in cut if entry["relationship"] == EdgeType.CAN_ESCALATE]
    assume_cuts = [entry for entry in cut if entry["relationship"] == EdgeType.CAN_ASSUME]

    # Cheapest, least disruptive fixes first
    ordered = escalation_cuts + assume_cuts
    total_cost = sum(entry["cut_cost"] for entry in ordered)

    return {
        "target": target,
        "total_attack_paths": len(exposed_users),
        "minimum_cut": ordered,
        "escalation_cuts": escalation_cuts,
        "assume_cuts": assume_cuts,
        "cut_size": len(ordered),
        "min_cut_cost": total_cost,
        "explanation": _explain(target, escalation_cuts, assume_cuts, total_cost, len(exposed_users)),
    }


def _explain(
    target: str,
    escalation_cuts: list,
    assume_cuts: list,
    total_cost: int,
    exposed_users: int,
) -> str:
    if not escalation_cuts and not assume_cuts:
        return f"No cut required — {target} is already unreachable."

    if not assume_cuts:
        return (
            f"Revoke {len(escalation_cuts)} escalation permission(s) "
            f"(remediation cost {total_cost}) to cut off all {exposed_users} exposed "
            f"user(s) from {target}. No trust policy changes are needed."
        )

    return (
        f"Apply {len(escalation_cuts)} permission revocation(s) and "
        f"{len(assume_cuts)} trust policy change(s) — total remediation cost {total_cost}. "
        f"This severs all {exposed_users} exposed user(s) from {target} and is the "
        f"provably minimum-cost solution (Edmonds-Karp max-flow min-cut)."
    )


def _empty(target: str, explanation: str) -> dict:
    return {
        "target": target,
        "total_attack_paths": 0,
        "minimum_cut": [],
        "escalation_cuts": [],
        "assume_cuts": [],
        "cut_size": 0,
        "min_cut_cost": 0,
        "explanation": explanation,
    }
