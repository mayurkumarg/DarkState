"""Analysis request models."""

from typing import Literal

from pydantic import BaseModel, Field


class SimulateRequest(BaseModel):
    """A hypothetical relationship to evaluate before granting it."""

    source: str = Field(..., max_length=256, alias="from", examples=["DevUser"])
    target: str = Field(..., max_length=256, alias="to", examples=["AdminRole"])
    type: Literal["CAN_ASSUME", "CAN_ESCALATE"] = "CAN_ASSUME"
    method_id: int | None = None
    scenario_name: str | None = Field(None, max_length=256)
    crown_jewels: list[str] | None = Field(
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
    permission_boundary: dict | None = None
    scp: dict | None = None
