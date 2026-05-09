from pydantic import BaseModel
from typing import List, Dict, Optional


# ── Scenario ──────────────────────────────────────────────────────────────────

class ScenarioRequest(BaseModel):
    scenario_name: str
    nodes: List[Dict]
    relationships: List[Dict]


class ScenarioResponse(BaseModel):
    status: str


# ── Attack Paths ──────────────────────────────────────────────────────────────

class AttackPathResponse(BaseModel):
    username: str
    paths: List[List[str]]
    hop_count: int
    risk_level: str


# ── Blast Radius ──────────────────────────────────────────────────────────────

class BlastRadiusResponse(BaseModel):
    identity: str
    reachable_roles: List[str]
    reachable_resources: List[str]
    blast_radius_score: int
    risk_level: str
    hops_to_admin: Optional[int]
    total_reachable_nodes: int


# ── Simulation ────────────────────────────────────────────────────────────────

class SimulateRequest(BaseModel):
    add_relationship: Dict  # {"from": str, "to": str, "type": str}


class SimulateResponse(BaseModel):
    new_attack_paths: List[str]
    existing_paths_affected: int
    risk_introduced: str
    recommendation: str


# ── Delta ─────────────────────────────────────────────────────────────────────

class DeltaRequest(BaseModel):
    baseline_scenario: str
    updated_scenario: str


class DeltaResponse(BaseModel):
    new_paths: List[Dict]
    resolved_paths: List[str]
    net_change: int
    regression: bool
    summary: str


# ── Minimum Cut ───────────────────────────────────────────────────────────────

class MinCutResponse(BaseModel):
    target: str
    total_attack_paths: int
    minimum_cut: List[Dict]
    cut_size: int
    explanation: str


# ── Policy Parser ─────────────────────────────────────────────────────────────

class PolicyParseRequest(BaseModel):
    policy_document: Dict
    permission_boundary: Optional[Dict] = None   # optional IAM permission boundary policy
    scp: Optional[Dict] = None                   # optional Organization SCP policy


class PolicyParseResponse(BaseModel):
    statement_count: int
    statements: List[Dict]
    dangerous_patterns: List[Dict]
    risk_level: str
