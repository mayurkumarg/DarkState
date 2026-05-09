from typing import Optional
from fastapi import APIRouter
from app.analysis.attack_paths import get_attack_paths
from app.analysis.blast_radius import get_blast_radius
from app.analysis.simulation import simulate_permission_change
from app.analysis.delta import compute_delta
from app.analysis.min_cut import get_minimum_cut
from app.models.schemas import SimulateRequest, DeltaRequest

router = APIRouter()


@router.get("/attack-path/{username}")
def attack_path(username: str, scenario_name: Optional[str] = None):
    return get_attack_paths(username, scenario_name)


@router.get("/blast-radius/{username}")
def blast_radius(username: str, scenario_name: Optional[str] = None):
    return get_blast_radius(username, scenario_name)


@router.post("/simulate")
def simulate(data: SimulateRequest):
    rel = data.add_relationship
    return simulate_permission_change(rel["from"], rel["to"])


@router.post("/delta")
def delta(data: DeltaRequest):
    return compute_delta(data.baseline_scenario, data.updated_scenario)


@router.get("/minimum-cut")
def minimum_cut(target: str = "AdminRole", scenario_name: Optional[str] = None):
    return get_minimum_cut(target, scenario_name)
