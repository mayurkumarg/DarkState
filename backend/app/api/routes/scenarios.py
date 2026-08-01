"""Scenario management endpoints."""

from typing import Annotated

from fastapi import APIRouter, Path

from app.core.validation import validate_scenario_name
from app.schemas.scenario import ScenarioRequest
from app.services import scenario_service

router = APIRouter(prefix="/scenarios", tags=["scenarios"])


@router.get("", summary="List scenarios in the graph")
def list_scenarios() -> dict:
    return {"scenarios": scenario_service.get_scenarios()}


@router.get("/samples", summary="List bundled sample scenarios")
def list_samples() -> dict:
    """Sample scenarios shipped with the application, ready to load."""
    return {"samples": scenario_service.available_samples()}


@router.post("/samples/{sample_id}/load", summary="Load a sample scenario")
def load_sample(sample_id: Annotated[str, Path(description="Sample id, e.g. enterprise_attack")]) -> dict:
    """
    Build a bundled sample into the graph.

    Idempotent — loading the same sample twice replaces it rather than
    duplicating its relationships.
    """
    return scenario_service.load_sample_scenario(validate_scenario_name(sample_id))


@router.post("", summary="Build a scenario from a definition")
def build_scenario(data: ScenarioRequest) -> dict:
    return scenario_service.build_scenario(data.model_dump(by_alias=True))


@router.get("/{scenario_name}", summary="Scenario contents")
def get_scenario(scenario_name: str) -> dict:
    return scenario_service.get_scenario(validate_scenario_name(scenario_name))


@router.delete("/{scenario_name}", summary="Delete a scenario")
def delete_scenario(scenario_name: str) -> dict:
    return scenario_service.delete_scenario(validate_scenario_name(scenario_name))
