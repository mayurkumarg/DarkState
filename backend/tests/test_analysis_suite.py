"""Blast radius, trust loops, shadow admins, Pareto remediation, simulation, delta."""

import pytest

from app.analysis.blast_radius import get_blast_radius
from app.analysis.delta import compute_delta
from app.analysis.pareto_cut import get_pareto_remediation
from app.analysis.shadow_admin import get_shadow_admins
from app.analysis.simulation import simulate_permission_change
from app.analysis.trust_loops import get_trust_loops
from app.core.errors import ValidationError
from app.graph.model import EdgeType, NodeType
from tests.conftest import build_graph


# ── Blast radius ──────────────────────────────────────────────────────────────

def test_blast_radius_scores_reachability(simple_graph):
    result = get_blast_radius(simple_graph, "DevUser")

    assert result["blast_radius_score"] > 0
    assert set(result["reachable_roles"]) == {"DevRole", "SupportRole", "AdminRole"}
    assert result["closest_highpriv_role"] == "AdminRole"


def test_blast_radius_includes_resources_behind_reachable_roles(simple_graph):
    result = get_blast_radius(simple_graph, "DevUser")

    assert "secrets-bucket" in result["reachable_resources"]


def test_isolated_identity_scores_zero(simple_graph):
    result = get_blast_radius(simple_graph, "IsolatedUser")

    assert result["blast_radius_score"] == 0
    assert result["risk_level"] == "LOW"


def test_blast_radius_never_exceeds_100(enterprise_graph):
    for user in enterprise_graph.users:
        assert 0 <= get_blast_radius(enterprise_graph, user)["blast_radius_score"] <= 100


def test_closer_admin_scores_higher_than_distant_one():
    """Proximity must dominate: one hop to admin beats four hops to admin."""
    near = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {"type": NodeType.ROLE, "name": "AdminRole"},
        ],
        relationships=[{"from": "U", "to": "AdminRole"}],
    )
    far = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {"type": NodeType.ROLE, "name": "R1"},
            {"type": NodeType.ROLE, "name": "R2"},
            {"type": NodeType.ROLE, "name": "R3"},
            {"type": NodeType.ROLE, "name": "AdminRole"},
        ],
        relationships=[
            {"from": "U", "to": "R1"},
            {"from": "R1", "to": "R2"},
            {"from": "R2", "to": "R3"},
            {"from": "R3", "to": "AdminRole"},
        ],
    )

    near_score = get_blast_radius(near, "U")["score_breakdown"]["proximity_score"]
    far_score = get_blast_radius(far, "U")["score_breakdown"]["proximity_score"]
    assert near_score > far_score


# ── Trust loops ───────────────────────────────────────────────────────────────

def test_detects_trust_cycle(cyclic_graph):
    result = get_trust_loops(cyclic_graph)

    assert result["total_loops"] == 1
    assert set(result["loops"][0]["nodes"]) == {"RoleA", "RoleB", "RoleC"}


def test_cycle_reports_external_entry_points(cyclic_graph):
    result = get_trust_loops(cyclic_graph)

    assert "CycleUser" in result["loops"][0]["entry_points"]
    # OutsideRole is downstream of the cycle, not an entry into it.
    assert "OutsideRole" not in result["loops"][0]["entry_points"]


def test_acyclic_graph_reports_no_loops(simple_graph):
    result = get_trust_loops(simple_graph)

    assert result["total_loops"] == 0
    assert result["risk_level"] == "NONE"


# ── Shadow admins ─────────────────────────────────────────────────────────────

def test_shadow_admin_excludes_explicitly_named_admins(enterprise_graph):
    result = get_shadow_admins(enterprise_graph)

    for entry in result["shadow_admins"]:
        assert "admin" not in entry["name"].lower()


def test_shadow_admin_ranking_is_ordered(enterprise_graph):
    result = get_shadow_admins(enterprise_graph)

    scores = [entry["centrality_score"] for entry in result["top_centrality_nodes"]]
    assert scores == sorted(scores, reverse=True)


def test_shadow_admin_handles_empty_graph():
    empty = build_graph(nodes=[{"type": NodeType.USER, "name": "Lonely"}], relationships=[])
    result = get_shadow_admins(empty)

    assert result["total_shadow_admins"] == 0
    assert result["risk_level"] == "NONE"


# ── Pareto remediation ────────────────────────────────────────────────────────

def test_pareto_returns_named_strategies(enterprise_graph):
    result = get_pareto_remediation(enterprise_graph, "AdminRole")

    assert result["pareto_frontier_size"] > 0
    assert set(result["strategies"]) == {"aggressive", "conservative", "balanced"}


def test_pareto_frontier_contains_no_dominated_option(enterprise_graph):
    frontier = get_pareto_remediation(enterprise_graph, "AdminRole")["pareto_frontier"]

    for a in frontier:
        for b in frontier:
            if a is b:
                continue
            strictly_better = (
                b["risk_reduction"] >= a["risk_reduction"]
                and b["disruption_cost"] <= a["disruption_cost"]
                and (
                    b["risk_reduction"] > a["risk_reduction"]
                    or b["disruption_cost"] < a["disruption_cost"]
                )
            )
            assert not strictly_better, f"{b} dominates {a}"


def test_pareto_conservative_is_never_costlier_than_aggressive(enterprise_graph):
    strategies = get_pareto_remediation(enterprise_graph, "AdminRole")["strategies"]

    assert strategies["conservative"]["disruption_cost"] <= strategies["aggressive"]["disruption_cost"]


def test_pareto_on_unreachable_target(simple_graph):
    result = get_pareto_remediation(simple_graph, "NoSuchRole")

    assert result["pareto_frontier"] == []
    assert "not found" in result["message"]


# ── Simulation ────────────────────────────────────────────────────────────────

def test_simulation_flags_a_new_admin_path(simple_graph):
    result = simulate_permission_change(simple_graph, "IsolatedUser", "SupportRole")

    assert result["risk_introduced"] in ("HIGH", "CRITICAL")
    assert result["total_newly_exposed_users"] >= 1


def test_simulation_does_not_mutate_the_graph(simple_graph):
    before = len(simple_graph.edges)
    simulate_permission_change(simple_graph, "IsolatedUser", "SupportRole")

    assert len(simple_graph.edges) == before
    assert not simple_graph.can_reach("IsolatedUser", "AdminRole")


def test_simulation_recognises_a_redundant_grant(simple_graph):
    result = simulate_permission_change(simple_graph, "DevUser", "DevRole")

    assert result["risk_introduced"] == "NONE"
    assert "already reach" in result["recommendation"]


def test_simulation_rejects_unknown_identity(simple_graph):
    with pytest.raises(ValidationError):
        simulate_permission_change(simple_graph, "Ghost", "AdminRole")


def test_simulation_rejects_self_loop(simple_graph):
    with pytest.raises(ValidationError):
        simulate_permission_change(simple_graph, "DevRole", "DevRole")


# ── Delta ─────────────────────────────────────────────────────────────────────

def test_delta_reports_regression_when_access_is_added(simple_graph):
    widened = build_graph(
        nodes=[{"name": n.name, "type": n.type} for n in simple_graph.nodes.values()],
        relationships=[
            {"from": e.source, "to": e.target, "type": e.type, "method_id": e.method_id}
            for e in simple_graph.edges
        ]
        + [{"from": "IsolatedUser", "to": "AdminRole"}],
    )

    result = compute_delta(simple_graph, widened)

    assert result["regression"] is True
    assert result["net_change"] > 0
    assert "IsolatedUser" in result["introduced"][0]["users"]


def test_delta_reports_improvement_when_access_is_removed(simple_graph):
    tightened = build_graph(
        nodes=[{"name": n.name, "type": n.type} for n in simple_graph.nodes.values()],
        relationships=[
            {"from": e.source, "to": e.target, "type": e.type, "method_id": e.method_id}
            for e in simple_graph.edges
            if e.type != EdgeType.CAN_ESCALATE
        ],
    )

    result = compute_delta(simple_graph, tightened)

    assert result["regression"] is False
    assert result["net_change"] < 0


def test_delta_of_identical_graphs_is_neutral(simple_graph):
    result = compute_delta(simple_graph, simple_graph)

    assert result["net_change"] == 0
    assert result["regression"] is False
    assert "No change" in result["summary"]
