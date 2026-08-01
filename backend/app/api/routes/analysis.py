"""
Analysis endpoints.

Every route here is a thin adapter: resolve the graph (via the shared
dependency), call one pure analysis function, cache the result. Errors
propagate to the handlers registered in app.core.errors, which is why there is
no try/except in this file.
"""

from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Query

from app.analysis.attack_paths import get_attack_paths
from app.analysis.blast_radius import get_blast_radius
from app.analysis.delta import compute_delta
from app.analysis.min_cut import get_minimum_cut
from app.analysis.min_cut_comparison import compare_min_cuts, prioritise_cuts
from app.analysis.pareto_cut import get_pareto_remediation
from app.analysis.shadow_admin import get_shadow_admins
from app.analysis.simulation import simulate_permission_change
from app.analysis.trust_loops import get_trust_loops
from app.api.deps import Graph, ScenarioName
from app.core.cache import cache_get, cache_set
from app.core.validation import validate_pagination, validate_role_name, validate_username
from app.graph.repository import load_graph_or_404
from app.schemas.analysis import DeltaRequest, SimulateRequest

router = APIRouter(prefix="/analysis", tags=["analysis"])

DEFAULT_TARGET = "AdminRole"


@router.get("/attack-paths/{username}", summary="Escalation paths from an identity")
def attack_paths(
    username: str,
    graph: Graph,
    scenario_name: ScenarioName,
    target_node: Annotated[Optional[str], Query(description="Restrict to one target role")] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> dict:
    """Cheapest privilege escalation route from `username` to each reachable role."""
    username = validate_username(username)
    target = validate_role_name(target_node) if target_node else None
    page, page_size = validate_pagination(page, page_size)

    key = {"username": username, "target": target, "page": page, "page_size": page_size}
    cached = cache_get("attack_paths", scenario_name, **key)
    if cached is not None:
        return cached

    result = get_attack_paths(graph, username, target, page, page_size)
    cache_set(result, "attack_paths", scenario_name, **key)
    return result


@router.get("/blast-radius/{username}", summary="Impact of compromising an identity")
def blast_radius(username: str, graph: Graph, scenario_name: ScenarioName) -> dict:
    """Score how much of the account is exposed if `username` is compromised."""
    username = validate_username(username)

    cached = cache_get("blast_radius", scenario_name, username=username)
    if cached is not None:
        return cached

    result = get_blast_radius(graph, username)
    cache_set(result, "blast_radius", scenario_name, username=username)
    return result


@router.get("/minimum-cut", summary="Cheapest complete remediation")
def minimum_cut(
    graph: Graph,
    scenario_name: ScenarioName,
    target: Annotated[str, Query(description="Role to isolate")] = DEFAULT_TARGET,
) -> dict:
    """Minimum-cost set of IAM changes that severs every user from `target`."""
    target = validate_role_name(target)

    cached = cache_get("min_cut", scenario_name, target=target)
    if cached is not None:
        return cached

    result = get_minimum_cut(graph, target)
    cache_set(result, "min_cut", scenario_name, target=target)
    return result


@router.get("/cut-recommendations", summary="Prioritised remediation queue")
def cut_recommendations(
    graph: Graph,
    scenario_name: ScenarioName,
    target: Annotated[str, Query()] = DEFAULT_TARGET,
    group_by: Annotated[Literal["severity", "cost", "type"], Query()] = "severity",
) -> dict:
    """The minimum cut grouped into work queues, most severe first."""
    return prioritise_cuts(graph, validate_role_name(target), group_by)


@router.get("/minimum-cut-comparison", summary="Compare remediation between two snapshots")
def minimum_cut_comparison(
    baseline_scenario: Annotated[str, Query(description="Before snapshot")],
    updated_scenario: Annotated[str, Query(description="After snapshot")],
    target: Annotated[str, Query()] = DEFAULT_TARGET,
) -> dict:
    """Show whether a remediation actually shrank the required fix."""
    return compare_min_cuts(
        load_graph_or_404(baseline_scenario),
        load_graph_or_404(updated_scenario),
        validate_role_name(target),
    )


@router.get("/pareto-remediation", summary="Best-value single changes")
def pareto_remediation(
    graph: Graph,
    scenario_name: ScenarioName,
    target: Annotated[str, Query()] = DEFAULT_TARGET,
) -> dict:
    """Pareto frontier trading risk reduction against operational disruption."""
    target = validate_role_name(target)

    cached = cache_get("pareto", scenario_name, target=target)
    if cached is not None:
        return cached

    result = get_pareto_remediation(graph, target)
    cache_set(result, "pareto", scenario_name, target=target)
    return result


@router.get("/trust-loops", summary="Circular trust detection")
def trust_loops(graph: Graph, scenario_name: ScenarioName) -> dict:
    """Strongly connected components — identities that mutually grant each other access."""
    cached = cache_get("trust_loops", scenario_name)
    if cached is not None:
        return cached

    result = get_trust_loops(graph)
    cache_set(result, "trust_loops", scenario_name)
    return result


@router.get("/shadow-admins", summary="Structurally administrative identities")
def shadow_admins(graph: Graph, scenario_name: ScenarioName) -> dict:
    """Identities with admin-equivalent influence but no administrative naming."""
    cached = cache_get("shadow_admins", scenario_name)
    if cached is not None:
        return cached

    result = get_shadow_admins(graph)
    cache_set(result, "shadow_admins", scenario_name)
    return result


@router.post("/simulate", summary="What-if for a proposed grant")
def simulate(data: SimulateRequest) -> dict:
    """
    Measure the attack surface a relationship would add, without creating it.

    Runs entirely in memory — the stored graph is never modified.
    """
    graph = load_graph_or_404(data.scenario_name)
    return simulate_permission_change(
        graph,
        source=validate_username(data.source),
        target=validate_role_name(data.target),
        edge_type=data.type,
        method_id=data.method_id,
        crown_jewels=data.crown_jewels,
    )


@router.post("/delta", summary="Attack surface change between snapshots")
def delta(data: DeltaRequest) -> dict:
    """Diff two scenarios to see whether access grew or shrank."""
    return compute_delta(
        load_graph_or_404(data.baseline_scenario),
        load_graph_or_404(data.updated_scenario),
    )


@router.get("/summary", summary="Dashboard rollup")
def summary(graph: Graph, scenario_name: ScenarioName) -> dict:
    """
    One call powering the dashboard.

    The dashboard previously issued five requests and stitched them together
    client-side, which meant five graph loads for one screen.
    """
    cached = cache_get("summary", scenario_name)
    if cached is not None:
        return cached

    stats = graph.stats()
    loops = get_trust_loops(graph)
    shadows = get_shadow_admins(graph)

    riskiest = sorted(
        (get_blast_radius(graph, user) for user in graph.users),
        key=lambda entry: entry["blast_radius_score"],
        reverse=True,
    )[:5]

    critical_edges = [
        edge.to_dict() for edge in graph.edges if edge.is_escalation and edge.severity == "CRITICAL"
    ]

    result = {
        "scenario_name": scenario_name,
        "graph": stats,
        "riskiest_identities": [
            {
                "identity": entry["identity"],
                "score": entry["blast_radius_score"],
                "risk_level": entry["risk_level"],
                "reachable_roles": len(entry["reachable_roles"]),
                "closest_highpriv_role": entry["closest_highpriv_role"],
            }
            for entry in riskiest
        ],
        "trust_loops": {"count": loops["total_loops"], "risk_level": loops["risk_level"]},
        "shadow_admins": {
            "count": shadows["total_shadow_admins"],
            "risk_level": shadows["risk_level"],
            "names": [entry["name"] for entry in shadows["shadow_admins"][:5]],
        },
        "critical_escalations": len(critical_edges),
        "overall_risk": _overall_risk(riskiest, loops, shadows, len(critical_edges)),
    }

    cache_set(result, "summary", scenario_name)
    return result


def _overall_risk(riskiest: list, loops: dict, shadows: dict, critical_edges: int) -> str:
    """Roll the individual signals into one headline grade."""
    top_score = riskiest[0]["blast_radius_score"] if riskiest else 0

    if top_score > 70 or critical_edges >= 5 or loops["risk_level"] == "CRITICAL":
        return "CRITICAL"
    if top_score > 50 or critical_edges >= 1 or shadows["risk_level"] in ("CRITICAL", "HIGH"):
        return "HIGH"
    if top_score > 25 or loops["total_loops"] > 0:
        return "MEDIUM"
    return "LOW"
