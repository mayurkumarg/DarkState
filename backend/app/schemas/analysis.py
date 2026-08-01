"""Analysis request models."""

from typing import Literal, Optional

from pydantic import BaseModel, Field


class SimulateRequest(BaseModel):
    """A hypothetical relationship to evaluate before granting it."""

    source: str = Field(..., max_length=256, alias="from", examples=["DevUser"])
    target: str = Field(..., max_length=256, alias="to", examples=["AdminRole"])
    type: Literal["CAN_ASSUME", "CAN_ESCALATE"] = "CAN_ASSUME"
    method_id: Optional[int] = None
    scenario_name: Optional[str] = Field(None, max_length=256)
    crown_jewels: Optional[list[str]] = Field(
        None,
        description="Roles to measure exposure against. Defaults to every privileged role.",
    )

    model_config = {"populate_by_name": True}


class DeltaRequest(BaseModel):
    """Two scenarios to compare."""

    baseline_scenario: str = Field(..., max_length=256)
    updated_scenario: str = Field(..., max_length=256)


class PolicyParseRequest(BaseModel):
    """An IAM policy document, optionally constrained by a boundary or SCP."""

    policy_document: dict
    permission_boundary: Optional[dict] = None
    scp: Optional[dict] = None
