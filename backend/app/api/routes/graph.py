"""Graph inspection endpoints backing the visualisation view."""

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import CurrentUser, ScenarioName
from app.core.cache import invalidate_all
from app.graph.builder import graph_builder
from app.graph.repository import get_visualisation_graph, graph_stats
from app.services import audit_service

router = APIRouter(prefix="/graph", tags=["graph"])


@router.get("", summary="Nodes and edges for visualisation")
def get_graph(
    scenario_name: ScenarioName,
    limit: Annotated[int, Query(ge=1, le=5000, description="Maximum nodes returned")] = 1500,
) -> dict:
    """
    Graph data shaped for the frontend renderer.

    Capped at `limit` nodes — the browser cannot usefully draw more, and an
    uncapped response on a real account would be tens of megabytes.
    """
    return get_visualisation_graph(scenario_name, limit)


@router.get("/stats", summary="Node and edge counts")
def stats(scenario_name: ScenarioName) -> dict:
    return graph_stats(scenario_name)


@router.delete("/clear", summary="Delete the entire graph")
def clear_graph(user: CurrentUser) -> dict:
    """
    Wipe every scenario.

    Authenticated because it is destructive and irreversible — it previously
    sat behind no auth at all.
    """
    remaining = graph_builder.clear_all()
    invalidate_all()

    audit_service.record(
        audit_service.Event.GRAPH_CLEARED,
        tenant_id=user["tenant_id"],
        user_id=user["user_id"],
        detail={"remaining_nodes": remaining},
    )

    return {"status": "cleared", "remaining_nodes": remaining}
