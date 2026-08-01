"""
Analysis router — all graph analysis endpoints.
Includes error handling, validation, and comprehensive logging.
"""

import logging
from typing import Optional
from fastapi import APIRouter, HTTPException, Query
from app.analysis.attack_paths import get_attack_paths
from app.analysis.blast_radius import get_blast_radius
from app.analysis.simulation import simulate_permission_change
from app.analysis.delta import compute_delta
from app.analysis.min_cut import get_minimum_cut
from app.analysis.min_cut_comparison import (
    compare_min_cuts_before_after,
    get_cut_recommendations_by_priority
)
from app.analysis.trust_loops import get_trust_loops
from app.analysis.shadow_admin import get_shadow_admins
from app.analysis.pareto_cut import get_pareto_remediation
from app.models.schemas import SimulateRequest, DeltaRequest
from app.cache import cache_get, cache_set
from app.validation import (
    validate_username,
    validate_role_name,
    validate_scenario_name,
    validate_page_number,
    ValidationError
)
from app.database.neo4j_connection import Neo4jConnectionError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/analysis", tags=["analysis"])


# ── Attack Paths ──────────────────────────────────────────────────────────────

@router.get("/attack-path/{username}")
def attack_path(
    username: str,
    scenario_name: Optional[str] = None,
    target_node: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """Get all attack paths from a user to reachable roles."""
    try:
        # Validate inputs
        username = validate_username(username)
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        if target_node:
            target_node = validate_role_name(target_node)
        page, page_size = validate_page_number(page, page_size)
        
        # Check cache
        cached = cache_get("attack_paths",
                          username=username, scenario=scenario_name,
                          target=target_node, page=page, page_size=page_size)
        if cached is not None:
            logger.debug(f"Cache HIT for attack paths: {username}")
            return cached
        
        logger.info(f"Computing attack paths for {username} in scenario {scenario_name}")
        result = get_attack_paths(username, scenario_name, target_node, page, page_size)
        
        # Cache result
        cache_set(result, "attack_paths",
                 username=username, scenario=scenario_name,
                 target=target_node, page=page, page_size=page_size)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in attack_path: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in attack_path: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in attack_path: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Blast Radius ──────────────────────────────────────────────────────────────

@router.get("/blast-radius/{username}")
def blast_radius(
    username: str,
    scenario_name: Optional[str] = None
):
    """Get blast radius score for a user."""
    try:
        # Validate inputs
        username = validate_username(username)
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        # Check cache
        cached = cache_get("blast_radius", username=username, scenario=scenario_name)
        if cached is not None:
            logger.debug(f"Cache HIT for blast radius: {username}")
            return cached
        
        logger.info(f"Computing blast radius for {username}")
        result = get_blast_radius(username, scenario_name)
        
        # Cache result
        cache_set(result, "blast_radius", username=username, scenario=scenario_name)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in blast_radius: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in blast_radius: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in blast_radius: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Minimum Cut ───────────────────────────────────────────────────────────────

@router.get("/minimum-cut")
def minimum_cut(
    target: str = Query("AdminRole"),
    scenario_name: Optional[str] = None
):
    """Get minimum cut to disconnect all paths to a target role."""
    try:
        # Validate inputs
        target = validate_role_name(target)
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        # Check cache
        cached = cache_get("min_cut", target=target, scenario=scenario_name)
        if cached is not None:
            logger.debug(f"Cache HIT for min cut: {target}")
            return cached
        
        logger.info(f"Computing min cut for target={target}, scenario={scenario_name}")
        result = get_minimum_cut(target, scenario_name)
        
        # Cache result
        cache_set(result, "min_cut", target=target, scenario=scenario_name)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in minimum_cut: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in minimum_cut: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in minimum_cut: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Min Cut Comparison (NEW) ──────────────────────────────────────────────────

@router.get("/minimum-cut-comparison")
def minimum_cut_comparison(
    target: str = Query("AdminRole"),
    baseline_scenario: str = Query(..., description="Baseline/before scenario"),
    updated_scenario: str = Query(..., description="Updated/after scenario")
):
    """Compare min cuts between two scenarios (before/after comparison)."""
    try:
        # Validate inputs
        target = validate_role_name(target)
        baseline_scenario = validate_scenario_name(baseline_scenario)
        updated_scenario = validate_scenario_name(updated_scenario)
        
        logger.info(f"Comparing min cuts: {baseline_scenario} -> {updated_scenario}")
        result = compare_min_cuts_before_after(target, baseline_scenario, updated_scenario)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in minimum_cut_comparison: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in minimum_cut_comparison: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in minimum_cut_comparison: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Cut Recommendations (NEW) ──────────────────────────────────────────────────

@router.get("/cut-recommendations")
def cut_recommendations(
    target: str = Query("AdminRole"),
    scenario_name: Optional[str] = None,
    group_by: str = Query("severity", pattern="^(severity|cost|type)$")
):
    """Get minimum cut recommendations grouped by priority."""
    try:
        # Validate inputs
        target = validate_role_name(target)
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        logger.info(f"Getting cut recommendations for {target}, grouped by {group_by}")
        result = get_cut_recommendations_by_priority(target, scenario_name, group_by)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in cut_recommendations: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in cut_recommendations: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in cut_recommendations: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Trust Loops ───────────────────────────────────────────────────────────────

@router.get("/trust-loops")
def trust_loops(scenario_name: Optional[str] = None):
    """Detect circular trust relationships."""
    try:
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        # Check cache
        cached = cache_get("trust_loops", scenario=scenario_name)
        if cached is not None:
            logger.debug(f"Cache HIT for trust loops")
            return cached
        
        logger.info(f"Computing trust loops for scenario {scenario_name}")
        result = get_trust_loops(scenario_name)
        
        # Cache result
        cache_set(result, "trust_loops", scenario=scenario_name)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in trust_loops: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in trust_loops: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in trust_loops: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Shadow Admins ─────────────────────────────────────────────────────────────

@router.get("/shadow-admins")
def shadow_admins(scenario_name: Optional[str] = None):
    """Detect shadow admin privilege patterns."""
    try:
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        # Check cache
        cached = cache_get("shadow_admins", scenario=scenario_name)
        if cached is not None:
            logger.debug(f"Cache HIT for shadow admins")
            return cached
        
        logger.info(f"Computing shadow admins for scenario {scenario_name}")
        result = get_shadow_admins(scenario_name)
        
        # Cache result
        cache_set(result, "shadow_admins", scenario=scenario_name)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in shadow_admins: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in shadow_admins: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in shadow_admins: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Pareto Remediation ────────────────────────────────────────────────────────

@router.get("/pareto-remediation")
def pareto_remediation(
    target: str = Query("AdminRole"),
    scenario_name: Optional[str] = None
):
    """Get Pareto-optimal remediation options."""
    try:
        # Validate inputs
        target = validate_role_name(target)
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
        
        # Check cache
        cached = cache_get("pareto", target=target, scenario=scenario_name)
        if cached is not None:
            logger.debug(f"Cache HIT for pareto remediation")
            return cached
        
        logger.info(f"Computing Pareto remediation for {target}")
        result = get_pareto_remediation(target, scenario_name)
        
        # Cache result
        cache_set(result, "pareto", target=target, scenario=scenario_name)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in pareto_remediation: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in pareto_remediation: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in pareto_remediation: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Simulation ────────────────────────────────────────────────────────────────

@router.post("/simulate")
def simulate(data: SimulateRequest):
    """Simulate a hypothetical permission change (what-if analysis)."""
    try:
        # Validation happens in Pydantic model
        logger.info(f"Simulating: {data.add_relationship.get('from')} -> {data.add_relationship.get('to')}")
        
        # Simulation is always live (no caching due to graph state changes)
        rel = data.add_relationship
        result = simulate_permission_change(rel["from"], rel["to"])
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in simulate: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in simulate: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in simulate: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Delta ─────────────────────────────────────────────────────────────────────

@router.post("/delta")
def delta(data: DeltaRequest):
    """Compute attack surface delta between two scenarios."""
    try:
        # Validation happens in Pydantic model
        logger.info(f"Computing delta: {data.baseline_scenario} vs {data.updated_scenario}")
        
        result = compute_delta(data.baseline_scenario, data.updated_scenario)
        
        return result
        
    except ValidationError as e:
        logger.warning(f"Validation error in delta: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in delta: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in delta: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")
