"""
Attack surface delta between two scenarios.

Used to answer "did last week's IAM changes make us safer?" — snapshot the
account before and after, then diff. Also useful as a CI gate: fail the build
when a Terraform change introduces new escalation paths.

Comparison is structural (which user can reach which privileged role) rather
than a diff of enumerated path strings. Path strings churn whenever any
intermediate role is renamed or a redundant hop appears, which produced large
diffs for changes that altered no real access.
"""

from app.graph.model import AttackGraph, is_high_privilege


def _exposure_map(graph: AttackGraph, targets: list[str]) -> dict[str, set[str]]:
    """{privileged role: set of users that can reach it}."""
    return {
        target: {user for user in graph.users if graph.can_reach(user, target)}
        for target in targets
    }


def compute_delta(baseline: AttackGraph, updated: AttackGraph) -> dict:
    """Compare two scenario graphs and report how the attack surface moved."""
    # Measure against every privileged role present in either snapshot, so a
    # newly created admin role is not silently excluded from the comparison.
    targets = sorted(
        {role for role in baseline.roles if is_high_privilege(role)}
        | {role for role in updated.roles if is_high_privilege(role)}
    )

    if not targets:
        return {
            "baseline_scenario": baseline.scenario,
            "updated_scenario": updated.scenario,
            "introduced": [],
            "resolved": [],
            "net_change": 0,
            "regression": False,
            "summary": "Neither scenario contains a privileged role to compare against.",
        }

    before = _exposure_map(baseline, targets)
    after = _exposure_map(updated, targets)

    introduced, resolved = [], []

    for target in targets:
        new_users = sorted(after.get(target, set()) - before.get(target, set()))
        gone_users = sorted(before.get(target, set()) - after.get(target, set()))

        if new_users:
            introduced.append({"target": target, "users": new_users, "count": len(new_users)})
        if gone_users:
            resolved.append({"target": target, "users": gone_users, "count": len(gone_users)})

    total_introduced = sum(entry["count"] for entry in introduced)
    total_resolved = sum(entry["count"] for entry in resolved)
    net_change = total_introduced - total_resolved

    return {
        "baseline_scenario": baseline.scenario,
        "updated_scenario": updated.scenario,
        "compared_targets": targets,
        "introduced": introduced,
        "resolved": resolved,
        "total_introduced": total_introduced,
        "total_resolved": total_resolved,
        "net_change": net_change,
        "regression": net_change > 0,
        "summary": _summarise(total_introduced, total_resolved, net_change),
    }


def _summarise(introduced: int, resolved: int, net_change: int) -> str:
    if net_change > 0:
        return (
            f"Security regressed: {introduced} new user-to-privileged-role exposure(s) "
            f"introduced against {resolved} resolved."
        )
    if net_change < 0:
        return (
            f"Security improved: {resolved} user-to-privileged-role exposure(s) resolved "
            f"against {introduced} introduced."
        )
    if introduced:
        return (
            f"Attack surface shifted but did not grow: {introduced} exposure(s) introduced "
            f"and {resolved} resolved."
        )
    return "No change in attack surface between the two scenarios."
