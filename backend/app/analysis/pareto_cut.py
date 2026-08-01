"""
Pareto-optimal remediation options.

A minimum cut answers "what is the cheapest complete fix?". Teams often cannot
apply a complete fix immediately, so this module answers the adjacent question:
of the single changes available, which give the best security return for the
operational disruption they cause?

Two competing objectives per candidate change:

    Risk reduction     share of currently-exposed users that lose all access
                       to the target once the edge is cut
    Disruption cost    1 to revoke an escalation permission, 3 to rewrite a
                       trust policy that legitimate workloads may depend on

Options dominated on both objectives are discarded; what remains is the Pareto
frontier, plus three named operating points on it.

Metric note
    The previous implementation enumerated every user-to-target path with a
    variable-length Cypher query and scored edges by the fraction of paths they
    appeared on. That is exponential in path length (it did not return on
    dense graphs), and path counts are dominated by combinatorial branching, so
    they overstate the value of edges near the target. Counting *exposed users
    actually severed* is polynomial and measures the outcome teams care about.
"""

from typing import Optional

from app.graph.model import AttackGraph, EdgeType
from app.parsers.escalation_registry import get_method

ESCALATE_COST = 1
ASSUME_COST = 3

#: Upper bound on candidate edges evaluated, so a very large account degrades
#: to "the most relevant options" instead of a slow request.
MAX_CANDIDATES = 400


def _exposed_users(graph: AttackGraph, target: str, blocked: Optional[tuple[str, str]] = None) -> set[str]:
    """Users that can reach `target`, optionally with one edge removed."""
    exposed = set()
    for user in graph.users:
        if _can_reach_without(graph, user, target, blocked):
            exposed.add(user)
    return exposed


def _can_reach_without(
    graph: AttackGraph,
    source: str,
    target: str,
    blocked: Optional[tuple[str, str]],
) -> bool:
    """Reachability check that ignores a single edge."""
    if source == target:
        return True

    seen = {source}
    stack = [source]

    while stack:
        node = stack.pop()
        for edge in graph.outgoing(node):
            if blocked is not None and (edge.source, edge.target) == blocked:
                continue
            if edge.target == target:
                return True
            if edge.target not in seen:
                seen.add(edge.target)
                stack.append(edge.target)

    return False


def _candidate_edges(graph: AttackGraph, target: str, exposed: set[str]) -> list:
    """
    Edges that could matter: those an exposed user can reach, and from whose
    head the target is still reachable. Everything else lies off all attack
    paths and cutting it changes nothing.
    """
    forward = set()
    for user in exposed:
        forward |= graph.reachable_from(user)
        forward.add(user)

    candidates = [
        edge
        for edge in graph.edges
        if edge.source in forward and (edge.target == target or graph.can_reach(edge.target, target))
    ]

    # Escalation edges are cheaper to remediate, so prefer them when capping.
    candidates.sort(key=lambda edge: (0 if edge.is_escalation else 1, edge.source, edge.target))
    return candidates[:MAX_CANDIDATES]


def _dominates(a: dict, b: dict) -> bool:
    """True when `a` is at least as good on both objectives and better on one."""
    return (
        a["risk_reduction"] >= b["risk_reduction"]
        and a["disruption_cost"] <= b["disruption_cost"]
        and (
            a["risk_reduction"] > b["risk_reduction"]
            or a["disruption_cost"] < b["disruption_cost"]
        )
    )


def _pareto_frontier(options: list[dict]) -> list[dict]:
    """Keep only the non-dominated options."""
    return [
        option
        for option in options
        if not any(other is not option and _dominates(other, option) for other in options)
    ]


def _remediation(edge, source: str, target: str) -> dict:
    """Build the fix instructions for one candidate edge."""
    if edge.is_escalation:
        meta = get_method(edge.method_id) or {}
        permissions = list(edge.permissions) or meta.get("permissions", [])
        return {
            "method_name": edge.method_name,
            "permissions": permissions,
            "severity": edge.severity or meta.get("severity", "UNKNOWN"),
            "aws_fix": meta.get("aws_fix")
            or f"Revoke {', '.join(permissions) or 'the escalation permissions'} from {source}",
        }

    return {
        "severity": "MEDIUM",
        "aws_fix": (
            f"aws iam update-assume-role-policy --role-name {target} "
            f"--policy-document file://trust-policy.json  "
            f"# remove the {source} principal from {target}'s trust policy"
        ),
    }


def get_pareto_remediation(graph: AttackGraph, target: str = "AdminRole") -> dict:
    """Generate the Pareto frontier of single-edge remediation options."""
    if not graph.has_node(target):
        return _empty(target, f"Role '{target}' was not found in this scenario.")

    exposed = _exposed_users(graph, target)
    if not exposed:
        return _empty(target, f"No user can reach {target}. No remediation is needed.")

    baseline = len(exposed)
    options = []

    for edge in _candidate_edges(graph, target, exposed):
        remaining = sum(
            1
            for user in exposed
            if _can_reach_without(graph, user, target, (edge.source, edge.target))
        )
        severed = baseline - remaining

        if severed == 0:
            continue  # cutting this edge changes nothing

        option = {
            "from": edge.source,
            "to": edge.target,
            "edge_type": edge.type,
            "risk_reduction": round((severed / baseline) * 100, 1),
            "users_severed": severed,
            "users_remaining": remaining,
            "disruption_cost": ESCALATE_COST if edge.is_escalation else ASSUME_COST,
        }
        option.update(_remediation(edge, edge.source, edge.target))
        options.append(option)

    if not options:
        return _empty(
            target,
            f"No single change severs any user from {target} — the graph has redundant "
            f"paths, so use the minimum cut for a complete fix.",
        )

    frontier = _pareto_frontier(options)
    frontier.sort(key=lambda option: (-option["risk_reduction"], option["disruption_cost"]))

    strategies = {
        # Most risk removed, whatever it costs operationally.
        "aggressive": max(frontier, key=lambda o: (o["risk_reduction"], -o["disruption_cost"])),
        # Least operational disruption, whatever risk remains.
        "conservative": min(frontier, key=lambda o: (o["disruption_cost"], -o["risk_reduction"])),
        # Best security return per unit of disruption.
        "balanced": max(frontier, key=lambda o: o["risk_reduction"] / o["disruption_cost"]),
    }

    return {
        "target": target,
        "exposed_users": baseline,
        "total_candidate_edges": len(options),
        "pareto_frontier": frontier,
        "pareto_frontier_size": len(frontier),
        "strategies": strategies,
        "message": (
            f"Evaluated {len(options)} candidate change(s) against {baseline} exposed user(s) "
            f"and found {len(frontier)} Pareto-optimal option(s). Choose 'aggressive' for "
            f"maximum risk reduction, 'conservative' for minimum disruption, or 'balanced' "
            f"for the best trade-off."
        ),
    }


def _empty(target: str, message: str) -> dict:
    return {
        "target": target,
        "exposed_users": 0,
        "total_candidate_edges": 0,
        "pareto_frontier": [],
        "pareto_frontier_size": 0,
        "strategies": {},
        "message": message,
    }
