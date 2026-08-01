"""
What-if simulation.

Answers: if I grant this trust relationship, what new attack surface do I
create? Intended to run before a policy change ships, not after.

The previous implementation wrote the hypothetical edge into Neo4j, re-queried,
then deleted it. That mutated the live graph for every concurrent reader, and
any failure between the write and the delete left a phantom permission behind
that would then show up in real analysis results. Simulation now runs entirely
against the in-memory copy of the graph, so the database is never touched.
"""

import copy
from typing import Optional

from app.core.errors import ValidationError
from app.graph.model import AttackGraph, Edge, EdgeType, is_high_privilege
from app.parsers.escalation_registry import CAN_ASSUME_EFFORT, get_method


def _exposed_users(graph: AttackGraph, target: str) -> set[str]:
    """Users that can reach the target."""
    return {user for user in graph.users if graph.can_reach(user, target)}


def _default_targets(graph: AttackGraph) -> list[str]:
    """
    Roles worth measuring exposure against.

    Defaults to every administrative-looking role rather than a hardcoded
    "AdminRole", so the simulation stays meaningful on real AWS accounts where
    no role happens to carry that name.
    """
    privileged = [role for role in graph.roles if is_high_privilege(role)]
    return privileged or graph.roles


def simulate_permission_change(
    graph: AttackGraph,
    source: str,
    target: str,
    edge_type: str = EdgeType.CAN_ASSUME,
    method_id: Optional[int] = None,
    crown_jewels: Optional[list[str]] = None,
) -> dict:
    """
    Measure the attack surface a proposed relationship would introduce.

    `crown_jewels` names the roles to measure exposure against; when omitted,
    every administrative-looking role in the scenario is used.
    """
    if not graph.has_node(source):
        raise ValidationError(f"'{source}' does not exist in this scenario")
    if not graph.has_node(target):
        raise ValidationError(f"'{target}' does not exist in this scenario")
    if source == target:
        raise ValidationError("A relationship cannot start and end at the same identity")

    targets = crown_jewels or _default_targets(graph)
    if not targets:
        return {
            "simulated_change": f"{source} -> {target}",
            "risk_introduced": "NONE",
            "new_exposures": [],
            "newly_exposed_resources": [],
            "recommendation": "This scenario has no privileged roles to measure exposure against.",
        }

    if any((edge.source, edge.target) == (source, target) for edge in graph.edges):
        return {
            "simulated_change": f"{source} -> {target}",
            "risk_introduced": "NONE",
            "new_exposures": [],
            "newly_exposed_resources": [],
            "recommendation": (
                f"{source} can already reach {target} directly — this change adds nothing new."
            ),
        }

    before = {name: _exposed_users(graph, name) for name in targets}
    before_resources = _reachable_resources(graph, targets, before)

    # Work on a copy so the caller's graph is left untouched.
    hypothetical = copy.deepcopy(graph)
    hypothetical.add_edge(_make_edge(source, target, edge_type, method_id))

    after = {name: _exposed_users(hypothetical, name) for name in targets}
    after_resources = _reachable_resources(hypothetical, targets, after)

    new_exposures = [
        {
            "target": name,
            "newly_exposed_users": sorted(after[name] - before[name]),
            "users_before": len(before[name]),
            "users_after": len(after[name]),
        }
        for name in targets
        if after[name] - before[name]
    ]

    newly_exposed_resources = sorted(after_resources - before_resources)
    total_new_users = sum(len(entry["newly_exposed_users"]) for entry in new_exposures)

    risk = _grade(total_new_users, len(newly_exposed_resources))

    return {
        "simulated_change": f"{source} -> {target}",
        "edge_type": edge_type,
        "measured_against": targets,
        "risk_introduced": risk,
        "new_exposures": new_exposures,
        "total_newly_exposed_users": total_new_users,
        "newly_exposed_resources": newly_exposed_resources,
        "recommendation": _recommend(source, target, risk, total_new_users, newly_exposed_resources),
    }


def _make_edge(source: str, target: str, edge_type: str, method_id: Optional[int]) -> Edge:
    if edge_type != EdgeType.CAN_ESCALATE:
        return Edge(source=source, target=target, type=EdgeType.CAN_ASSUME, effort=CAN_ASSUME_EFFORT)

    meta = get_method(method_id) or {}
    return Edge(
        source=source,
        target=target,
        type=EdgeType.CAN_ESCALATE,
        effort=meta.get("effort_score", 3),
        method_id=method_id,
        method_name=meta.get("name", "Hypothetical escalation"),
        permissions=tuple(meta.get("permissions", ())),
        severity=meta.get("severity", "HIGH"),
    )


def _reachable_resources(graph: AttackGraph, targets: list[str], exposure: dict) -> set[str]:
    """Resources reachable by any user that can reach one of the targets."""
    users = set()
    for exposed in exposure.values():
        users |= exposed

    resources: set[str] = set()
    for user in users:
        resources |= graph.resources_of(graph.reachable_from(user) | {user})
    return resources


def _grade(new_users: int, new_resources: int) -> str:
    if new_users == 0 and new_resources == 0:
        return "NONE"
    if new_users >= 3 or new_resources >= 5:
        return "CRITICAL"
    if new_users >= 1:
        return "HIGH"
    return "MEDIUM"


def _recommend(source: str, target: str, risk: str, new_users: int, new_resources: list) -> str:
    if risk == "NONE":
        return (
            f"Safe to apply — granting {source} -> {target} introduces no new access "
            f"to any privileged role."
        )
    if risk == "CRITICAL":
        return (
            f"Do not apply. Granting {source} -> {target} gives {new_users} additional "
            f"user(s) a path to privileged roles and exposes {len(new_resources)} more resource(s)."
        )
    if risk == "HIGH":
        return (
            f"Apply with caution. Granting {source} -> {target} gives {new_users} additional "
            f"user(s) a path to privileged roles. Review whether that access is intended."
        )
    return (
        f"Low impact. Granting {source} -> {target} exposes {len(new_resources)} additional "
        f"resource(s) but no new privileged-role access."
    )
