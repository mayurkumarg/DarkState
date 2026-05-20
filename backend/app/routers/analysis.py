from typing import Optional
from fastapi import APIRouter
from app.analysis.attack_paths import get_attack_paths
from app.analysis.blast_radius import get_blast_radius
from app.analysis.simulation import simulate_permission_change
from app.analysis.delta import compute_delta
from app.analysis.min_cut import get_minimum_cut
from app.analysis.trust_loops import get_trust_loops
from app.analysis.shadow_admin import get_shadow_admins
from app.analysis.pareto_cut import get_pareto_remediation
from app.models.schemas import SimulateRequest, DeltaRequest
from app.cache import cache_get, cache_set

router = APIRouter()


@router.get("/attack-path/{username}")
def attack_path(
    username: str,
    scenario_name: Optional[str] = None,
    target_node: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
):
    cached = cache_get("attack_paths",
                       username=username, scenario=scenario_name,
                       target=target_node, page=page, page_size=page_size)
    if cached is not None:
        return cached
    result = get_attack_paths(username, scenario_name, target_node, page, page_size)
    cache_set(result, "attack_paths",
              username=username, scenario=scenario_name,
              target=target_node, page=page, page_size=page_size)
    return result


@router.get("/blast-radius/{username}")
def blast_radius(username: str, scenario_name: Optional[str] = None):
    cached = cache_get("blast_radius", username=username, scenario=scenario_name)
    if cached is not None:
        return cached
    result = get_blast_radius(username, scenario_name)
    cache_set(result, "blast_radius", username=username, scenario=scenario_name)
    return result


@router.get("/minimum-cut")
def minimum_cut(target: str = "AdminRole", scenario_name: Optional[str] = None):
    cached = cache_get("min_cut", target=target, scenario=scenario_name)
    if cached is not None:
        return cached
    result = get_minimum_cut(target, scenario_name)
    cache_set(result, "min_cut", target=target, scenario=scenario_name)
    return result


@router.get("/trust-loops")
def trust_loops(scenario_name: Optional[str] = None):
    cached = cache_get("trust_loops", scenario=scenario_name)
    if cached is not None:
        return cached
    result = get_trust_loops(scenario_name)
    cache_set(result, "trust_loops", scenario=scenario_name)
    return result


@router.get("/shadow-admins")
def shadow_admins(scenario_name: Optional[str] = None):
    cached = cache_get("shadow_admins", scenario=scenario_name)
    if cached is not None:
        return cached
    result = get_shadow_admins(scenario_name)
    cache_set(result, "shadow_admins", scenario=scenario_name)
    return result


@router.get("/pareto-remediation")
def pareto_remediation(target: str = "AdminRole", scenario_name: Optional[str] = None):
    cached = cache_get("pareto", target=target, scenario=scenario_name)
    if cached is not None:
        return cached
    result = get_pareto_remediation(target, scenario_name)
    cache_set(result, "pareto", target=target, scenario=scenario_name)
    return result


@router.post("/simulate")
def simulate(data: SimulateRequest):
    # Simulation is always live — no caching (graph state changes temporarily)
    rel = data.add_relationship
    return simulate_permission_change(rel["from"], rel["to"])


@router.post("/delta")
def delta(data: DeltaRequest):
    return compute_delta(data.baseline_scenario, data.updated_scenario)
