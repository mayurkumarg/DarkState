"""Minimum-cut remediation."""

from app.analysis.min_cut import get_minimum_cut
from app.analysis.min_cut_comparison import compare_min_cuts, prioritise_cuts
from app.graph.model import EdgeType, NodeType
from tests.conftest import build_graph


def _severs_all_users(graph, cut, target) -> bool:
    """Apply a cut to a copy of the graph and confirm nobody reaches the target."""
    removed = {(entry["from"], entry["to"]) for entry in cut}
    pruned = build_graph(
        nodes=[
            {"name": node.name, "type": node.type, "resource_type": node.resource_type}
            for node in graph.nodes.values()
        ],
        relationships=[
            {"from": edge.source, "to": edge.target, "type": edge.type, "method_id": edge.method_id}
            for edge in graph.edges
            if (edge.source, edge.target) not in removed
        ],
    )
    return not any(pruned.can_reach(user, target) for user in pruned.users)


def test_cut_disconnects_the_target(simple_graph):
    result = get_minimum_cut(simple_graph, "AdminRole")

    assert result["cut_size"] > 0
    assert _severs_all_users(simple_graph, result["minimum_cut"], "AdminRole")


def test_prefers_cheap_escalation_edge_over_trust_policy(simple_graph):
    """
    The chain is DevUser -> DevRole -> SupportRole =escalate=> AdminRole.

    Cutting the escalation edge costs 1; any assume-role edge costs 3. The
    algorithm must pick the escalation edge.
    """
    result = get_minimum_cut(simple_graph, "AdminRole")

    assert result["min_cut_cost"] == 1
    assert len(result["escalation_cuts"]) == 1
    assert result["assume_cuts"] == []
    assert result["escalation_cuts"][0]["to"] == "AdminRole"


def test_every_cut_carries_a_remediation_command(enterprise_graph):
    result = get_minimum_cut(enterprise_graph, "AdminRole")

    assert result["minimum_cut"]
    for entry in result["minimum_cut"]:
        assert entry["aws_fix"].strip()


def test_unknown_target_is_reported(simple_graph):
    result = get_minimum_cut(simple_graph, "NoSuchRole")

    assert result["cut_size"] == 0
    assert "not found" in result["explanation"]


def test_unreachable_target_needs_no_cut(simple_graph):
    result = get_minimum_cut(simple_graph, "DevRole")
    # DevRole is reachable, so use a role nobody reaches instead.
    isolated = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "SomeUser"},
            {"type": NodeType.ROLE, "name": "OrphanRole"},
        ],
        relationships=[],
    )

    assert result["cut_size"] >= 1
    assert get_minimum_cut(isolated, "OrphanRole")["cut_size"] == 0


def test_antiparallel_edges_do_not_inflate_the_cut():
    """
    A <-> B in both directions must not let residual flow reuse real capacity.

    Without the virtual-node split, Edmonds-Karp overstates capacity here and
    returns a cut that does not actually disconnect the target.
    """
    graph = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {"type": NodeType.ROLE, "name": "A"},
            {"type": NodeType.ROLE, "name": "B"},
            {"type": NodeType.ROLE, "name": "AdminRole"},
        ],
        relationships=[
            {"from": "U", "to": "A"},
            {"from": "A", "to": "B"},
            {"from": "B", "to": "A"},
            {"from": "B", "to": "AdminRole"},
        ],
    )

    result = get_minimum_cut(graph, "AdminRole")
    assert _severs_all_users(graph, result["minimum_cut"], "AdminRole")


def test_enterprise_cut_actually_disconnects_admin(enterprise_graph):
    """End-to-end check on the 100-node sample."""
    result = get_minimum_cut(enterprise_graph, "AdminRole")

    assert result["total_attack_paths"] > 0
    assert _severs_all_users(enterprise_graph, result["minimum_cut"], "AdminRole")


def test_prioritised_queue_is_severity_ordered(enterprise_graph):
    result = prioritise_cuts(enterprise_graph, "AdminRole", group_by="severity")

    assert result["total_cuts"] > 0
    ranks = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    scores = [ranks.get(entry.get("severity", "UNKNOWN"), 0) for entry in result["recommended_order"]]
    assert scores == sorted(scores, reverse=True)


def test_comparison_detects_improvement(simple_graph):
    """Removing the escalation edge must register as an improvement."""
    remediated = build_graph(
        nodes=[
            {"name": node.name, "type": node.type} for node in simple_graph.nodes.values()
        ],
        relationships=[
            {"from": edge.source, "to": edge.target, "type": edge.type}
            for edge in simple_graph.edges
            if edge.type != EdgeType.CAN_ESCALATE
        ],
    )

    result = compare_min_cuts(simple_graph, remediated, "AdminRole")

    assert result["improved"] is True
    assert result["regression"] is False
    assert result["exposure_change"] < 0
