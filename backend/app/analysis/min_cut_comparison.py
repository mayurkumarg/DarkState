"""
Min-cut comparison and prioritised remediation.

Two views built on top of the minimum cut:

  * compare_min_cuts — run the cut against a before and an after snapshot to
    show whether a remediation actually shrank the required fix, and by how
    much. This is what turns DarkState into a CI gate.

  * prioritise_cuts — group a single scenario's cut into work queues so a team
    can pick up the highest-value changes first.
"""

from collections import defaultdict
from typing import Literal

from app.analysis.min_cut import get_minimum_cut
from app.graph.model import SEVERITY_RANK, AttackGraph, EdgeType

GroupBy = Literal["severity", "cost", "type"]


def compare_min_cuts(baseline: AttackGraph, updated: AttackGraph, target: str) -> dict:
    """Compare the minimum cut required by two snapshots of the same account."""
    before = get_minimum_cut(baseline, target)
    after = get_minimum_cut(updated, target)

    before_edges = {(entry["from"], entry["to"]): entry for entry in before["minimum_cut"]}
    after_edges = {(entry["from"], entry["to"]): entry for entry in after["minimum_cut"]}

    resolved = [before_edges[key] for key in before_edges.keys() - after_edges.keys()]
    introduced = [after_edges[key] for key in after_edges.keys() - before_edges.keys()]
    unchanged = [after_edges[key] for key in before_edges.keys() & after_edges.keys()]

    cost_change = after["min_cut_cost"] - before["min_cut_cost"]
    exposure_change = after["total_attack_paths"] - before["total_attack_paths"]

    return {
        "target": target,
        "baseline_scenario": baseline.scenario,
        "updated_scenario": updated.scenario,
        "baseline": {
            "exposed_users": before["total_attack_paths"],
            "cuts_required": before["cut_size"],
            "remediation_cost": before["min_cut_cost"],
            "cuts": before["minimum_cut"],
        },
        "updated": {
            "exposed_users": after["total_attack_paths"],
            "cuts_required": after["cut_size"],
            "remediation_cost": after["min_cut_cost"],
            "cuts": after["minimum_cut"],
        },
        "resolved_cuts": resolved,
        "introduced_cuts": introduced,
        "unchanged_cuts": unchanged,
        "cost_change": cost_change,
        "exposure_change": exposure_change,
        "improved": exposure_change < 0 or (exposure_change == 0 and cost_change < 0),
        "regression": exposure_change > 0 or (exposure_change == 0 and cost_change > 0),
        "summary": _summarise(before, after, cost_change, exposure_change),
    }


def _summarise(before: dict, after: dict, cost_change: int, exposure_change: int) -> str:
    if exposure_change < 0:
        return (
            f"Improved: {abs(exposure_change)} fewer user(s) can reach {after['target']}, "
            f"and the remediation cost fell from {before['min_cut_cost']} to {after['min_cut_cost']}."
            if cost_change <= 0
            else f"Improved: {abs(exposure_change)} fewer user(s) can reach {after['target']}."
        )
    if exposure_change > 0:
        return (
            f"Regressed: {exposure_change} additional user(s) can now reach {after['target']}, "
            f"raising the remediation cost by {cost_change}."
        )
    if cost_change:
        direction = "fell" if cost_change < 0 else "rose"
        return (
            f"Exposure is unchanged, but the remediation cost {direction} by "
            f"{abs(cost_change)} — the graph was restructured without changing who has access."
        )
    return "No change: both snapshots require the same minimum cut."


def prioritise_cuts(graph: AttackGraph, target: str, group_by: GroupBy = "severity") -> dict:
    """Group the minimum cut into prioritised remediation queues."""
    result = get_minimum_cut(graph, target)
    cuts = result["minimum_cut"]

    if not cuts:
        return {
            "target": target,
            "group_by": group_by,
            "groups": {},
            "total_cuts": 0,
            "recommended_order": [],
            "message": result["explanation"],
        }

    groups: dict[str, list] = defaultdict(list)

    for entry in cuts:
        if group_by == "severity":
            key = entry.get("severity") or ("MEDIUM" if entry["relationship"] == EdgeType.CAN_ASSUME else "UNKNOWN")
        elif group_by == "cost":
            key = "low_cost" if entry["cut_cost"] <= 1 else "higher_cost"
        else:
            key = entry["relationship"]
        groups[key].append(entry)

    # Highest severity, then cheapest, gets worked first.
    recommended = sorted(
        cuts,
        key=lambda entry: (
            -SEVERITY_RANK.get(entry.get("severity", "UNKNOWN"), 0),
            entry["cut_cost"],
            entry["from"],
        ),
    )

    return {
        "target": target,
        "group_by": group_by,
        "groups": dict(groups),
        "group_sizes": {key: len(value) for key, value in groups.items()},
        "total_cuts": len(cuts),
        "total_cost": result["min_cut_cost"],
        "recommended_order": recommended,
        "message": (
            f"{len(cuts)} change(s) fully isolate {target}, grouped by {group_by}. "
            f"Work the recommended order to remove the most severe exposure first."
        ),
    }
