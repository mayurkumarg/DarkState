"""Scenario request/response models."""

from typing import Literal

from pydantic import BaseModel, Field


class ScenarioNode(BaseModel):
    type: Literal["User", "Role", "Resource"]
    name: str = Field(..., max_length=256)
    resource_type: str | None = Field(None, max_length=64)
    permissions: list[str] | None = None


class ScenarioRelationship(BaseModel):
    from_: str = Field(..., alias="from", max_length=256)
    to: str = Field(..., max_length=256)
    type: Literal["CAN_ASSUME", "CAN_ESCALATE", "HAS_ACCESS"] = "CAN_ASSUME"
    method_id: int | None = None

    model_config = {"populate_by_name": True}


class ScenarioRequest(BaseModel):
    """A complete scenario definition."""

    scenario_name: str = Field(..., max_length=256, examples=["EnterpriseAttack"])
    description: str = Field("", max_length=1000)
    nodes: list[ScenarioNode]
    relationships: list[ScenarioRelationship] = []


class ScenarioBuildResponse(BaseModel):
    status: str
    scenario_name: str
    nodes: int
    can_assume_edges: int
    can_escalate_edges: int
    has_access_edges: int
    total_relationships: int


class ScenarioSummary(BaseModel):
    name: str
    nodes: int
    relationships: int
