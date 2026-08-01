"""Attack path discovery."""

import pytest

from app.analysis.attack_paths import get_attack_paths


def test_finds_path_to_admin(simple_graph):
    result = get_attack_paths(simple_graph, "DevUser")

    targets = {path["target"] for path in result["paths"]}
    assert "AdminRole" in targets
    assert result["risk_level"] == "CRITICAL"


def test_path_records_every_hop(simple_graph):
    result = get_attack_paths(simple_graph, "DevUser", target_node="AdminRole")

    path = result["paths"][0]
    assert path["path"] == ["DevUser", "DevRole", "SupportRole", "AdminRole"]
    assert path["hops"] == 3
    assert path["uses_escalation"] is True


def test_escalation_step_carries_method_metadata(simple_graph):
    result = get_attack_paths(simple_graph, "DevUser", target_node="AdminRole")

    escalation = [step for step in result["paths"][0]["steps"] if step["type"] == "CAN_ESCALATE"]
    assert len(escalation) == 1
    assert escalation[0]["method_id"] == 1
    assert escalation[0]["severity"] == "CRITICAL"
    assert escalation[0]["permissions"]
    assert "escalates to" in escalation[0]["explanation"]


def test_isolated_user_has_no_paths(simple_graph):
    result = get_attack_paths(simple_graph, "IsolatedUser")

    assert result["paths"] == []
    assert result["total_paths"] == 0
    assert result["risk_level"] == "NONE"


def test_unknown_user_reports_clearly(simple_graph):
    result = get_attack_paths(simple_graph, "GhostUser")

    assert result["total_paths"] == 0
    assert "does not exist" in result["message"]


def test_resources_are_not_reported_as_pivot_targets(simple_graph):
    """A bucket is an endpoint, not an identity an attacker moves through."""
    result = get_attack_paths(simple_graph, "DevUser")

    assert "secrets-bucket" not in {path["target"] for path in result["paths"]}


def test_paths_are_ordered_by_attacker_effort(enterprise_graph):
    result = get_attack_paths(enterprise_graph, "DevUser", page_size=100)

    efforts = [path["effort_score"] for path in result["paths"]]
    assert efforts == sorted(efforts)


def test_cheapest_route_wins_over_shortest_hop_count():
    """
    Effort, not hop count, decides the reported path.

    Two routes reach Target: a 1-hop escalation costing 5, and a 3-hop chain of
    assume-role grants costing 3. The cheaper chain must win.
    """
    from app.graph.model import EdgeType, NodeType
    from tests.conftest import build_graph

    graph = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "Start"},
            {"type": NodeType.ROLE, "name": "Hop1"},
            {"type": NodeType.ROLE, "name": "Hop2"},
            {"type": NodeType.ROLE, "name": "Target"},
        ],
        relationships=[
            # method 3 carries effort_score 5, the most expensive tier
            {"from": "Start", "to": "Target", "type": EdgeType.CAN_ESCALATE, "method_id": 3},
            {"from": "Start", "to": "Hop1"},
            {"from": "Hop1", "to": "Hop2"},
            {"from": "Hop2", "to": "Target"},
        ],
    )

    result = get_attack_paths(graph, "Start", target_node="Target")
    path = result["paths"][0]

    assert path["hops"] == 3, "the cheaper multi-hop chain should be chosen"
    assert path["effort_score"] == 3


def test_pagination_splits_results(enterprise_graph):
    # SecurityAuditor reaches 12 roles, enough to span several pages.
    first = get_attack_paths(enterprise_graph, "SecurityAuditor", page=1, page_size=5)
    second = get_attack_paths(enterprise_graph, "SecurityAuditor", page=2, page_size=5)

    assert len(first["paths"]) == 5
    assert first["total_pages"] == 3
    assert first["paths"][0]["target"] != second["paths"][0]["target"]


def test_paths_never_revisit_a_node(cyclic_graph):
    """A cycle must not produce a path that loops through the same role twice."""
    result = get_attack_paths(cyclic_graph, "CycleUser", page_size=100)

    for path in result["paths"]:
        assert len(path["path"]) == len(set(path["path"]))


@pytest.mark.parametrize("username", ["DevUser", "Contractor", "InternUser"])
def test_enterprise_users_reach_admin(enterprise_graph, username):
    result = get_attack_paths(enterprise_graph, username, page_size=100)

    assert result["total_paths"] > 0
    assert "AdminRole" in {path["target"] for path in result["paths"]}
