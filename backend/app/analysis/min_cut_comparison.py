"""
Advanced min-cut analysis with before/after comparison.
Compares two scenarios (baseline and after simulation) to show the impact of changes.
"""

import logging
from typing import Dict, List, Optional, Any
from app.analysis.min_cut import get_minimum_cut
from app.analysis.attack_paths import get_attack_paths
from app.database.neo4j_connection import neo4j_db

logger = logging.getLogger(__name__)


def compare_min_cuts_before_after(
    target: str,
    baseline_scenario: str,
    updated_scenario: str
) -> Dict[str, Any]:
    """
    Compare minimum cuts between two scenarios (before and after a remediation).
    Shows impact of changes on attack surface reduction.
    
    Args:
        target: Target role (e.g., "AdminRole")
        baseline_scenario: Original scenario name
        updated_scenario: Updated scenario name after remediation
        
    Returns:
        Comparison dict with before/after cuts and metrics
    """
    try:
        logger.info(f"Comparing min cuts: {baseline_scenario} -> {updated_scenario} (target={target})")
        
        # Get min cut for baseline scenario
        baseline_cut = get_minimum_cut(target=target, scenario_name=baseline_scenario)
        logger.debug(f"Baseline cut: {len(baseline_cut.get('minimum_cut', []))} cuts needed")
        
        # Get min cut for updated scenario
        updated_cut = get_minimum_cut(target=target, scenario_name=updated_scenario)
        logger.debug(f"Updated cut: {len(updated_cut.get('minimum_cut', []))} cuts needed")
        
        baseline_cuts = baseline_cut.get("minimum_cut", [])
        updated_cuts = updated_cut.get("minimum_cut", [])
        baseline_paths = baseline_cut.get("total_attack_paths", 0)
        updated_paths = updated_cut.get("total_attack_paths", 0)
        
        # Identify which cuts were removed
        baseline_cut_set = {(c["from"], c["to"]) for c in baseline_cuts}
        updated_cut_set = {(c["from"], c["to"]) for c in updated_cuts}
        removed_cuts = list(baseline_cut_set - updated_cut_set)
        new_cuts = list(updated_cut_set - baseline_cut_set)
        
        # Map back to cut details
        removed_cuts_detail = [c for c in baseline_cuts if (c["from"], c["to"]) in removed_cuts]
        new_cuts_detail = [c for c in updated_cuts if (c["from"], c["to"]) in new_cuts]
        
        # Calculate metrics
        cut_reduction = len(baseline_cuts) - len(updated_cuts)
        paths_reduction = baseline_paths - updated_paths
        cost_reduction = (
            sum(c.get("cut_cost", 1) for c in baseline_cuts) -
            sum(c.get("cut_cost", 1) for c in updated_cuts)
        )
        
        paths_eliminated = paths_reduction > 0
        
        comparison_result = {
            "baseline_scenario": baseline_scenario,
            "updated_scenario": updated_scenario,
            "target": target,
            
            # Baseline metrics
            "baseline": {
                "attack_paths": baseline_paths,
                "cuts_required": len(baseline_cuts),
                "total_cost": sum(c.get("cut_cost", 1) for c in baseline_cuts),
                "cuts": baseline_cuts
            },
            
            # Updated metrics
            "updated": {
                "attack_paths": updated_paths,
                "cuts_required": len(updated_cuts),
                "total_cost": sum(c.get("cut_cost", 1) for c in updated_cuts),
                "cuts": updated_cuts
            },
            
            # Comparison/Delta
            "delta": {
                "paths_eliminated": paths_reduction,
                "cuts_reduced": cut_reduction,
                "cost_reduced": cost_reduction,
                "removed_cuts": removed_cuts_detail,
                "new_cuts": new_cuts_detail,
            },
            
            # Assessment
            "assessment": {
                "effective": paths_eliminated,
                "summary": _generate_assessment_summary(
                    baseline_paths,
                    updated_paths,
                    cut_reduction,
                    cost_reduction,
                    target
                ),
                "recommendation": _generate_recommendation(
                    paths_eliminated,
                    cut_reduction,
                    updated_paths,
                    target
                )
            }
        }
        
        logger.info(f"Comparison complete: {paths_reduction} paths eliminated, "
                   f"{cut_reduction} cuts reduced")
        
        return comparison_result
        
    except Exception as e:
        logger.error(f"Error comparing min cuts: {e}")
        raise


def _generate_assessment_summary(
    baseline_paths: int,
    updated_paths: int,
    cut_reduction: int,
    cost_reduction: int,
    target: str
) -> str:
    """Generate human-readable assessment summary."""
    if baseline_paths == 0:
        return f"No baseline attack paths found to {target}."
    
    if updated_paths == 0:
        return (f"✓ FULLY REMEDIATED: All {baseline_paths} attack paths to {target} eliminated! "
                f"Remediation cost: {cost_reduction if cost_reduction >= 0 else 'unknown'}")
    
    reduction_pct = (100 * (baseline_paths - updated_paths) / baseline_paths) if baseline_paths > 0 else 0
    
    if reduction_pct == 100:
        return f"✓ All attack paths to {target} eliminated."
    elif reduction_pct >= 50:
        return (f"✓ Significant progress: {updated_paths}/{baseline_paths} attack paths remain to {target} "
                f"({reduction_pct:.1f}% reduction). {cut_reduction} fewer cuts needed.")
    elif reduction_pct > 0:
        return (f"Partial improvement: {updated_paths}/{baseline_paths} attack paths remain to {target} "
                f"({reduction_pct:.1f}% reduction).")
    else:
        return f"No change: {updated_paths} attack paths to {target}."


def _generate_recommendation(
    effective: bool,
    cut_reduction: int,
    remaining_paths: int,
    target: str
) -> str:
    """Generate actionable recommendation."""
    if effective and remaining_paths == 0:
        return f"READY FOR DEPLOYMENT: All paths to {target} eliminated."
    
    if effective and cut_reduction > 0:
        return f"GOOD: Apply changes and continue remediation. {cut_reduction} fewer cuts needed going forward."
    
    if effective and remaining_paths > 0:
        return f"IN PROGRESS: Some paths eliminated, but {remaining_paths} remain to {target}. Continue."
    
    return f"REVIEW REQUIRED: Changes did not reduce attack surface. Revise remediation strategy."


def get_cut_recommendations_by_priority(
    target: str = "AdminRole",
    scenario_name: Optional[str] = None,
    group_by: str = "severity"
) -> Dict[str, List[Any]]:
    """
    Get minimum cut recommendations grouped by priority/severity.
    
    Args:
        target: Target role
        scenario_name: Scenario name
        group_by: Grouping strategy ("severity", "cost", "type")
        
    Returns:
        Grouped cut recommendations with guidance
    """
    try:
        logger.info(f"Generating cut recommendations for {target} (grouped by {group_by})")
        
        min_cut_result = get_minimum_cut(target=target, scenario_name=scenario_name)
        cuts = min_cut_result.get("minimum_cut", [])
        
        if not cuts:
            return {"message": "No cuts needed - no attack paths found"}
        
        if group_by == "severity":
            grouped = _group_by_severity(cuts)
        elif group_by == "cost":
            grouped = _group_by_cost(cuts)
        elif group_by == "type":
            grouped = _group_by_type(cuts)
        else:
            grouped = {"all": cuts}
        
        # Add guidance for each group
        for group_key, group_cuts in grouped.items():
            if isinstance(group_cuts, dict):
                group_cuts["priority"] = _calculate_group_priority(group_key, group_by)
                group_cuts["estimated_effort"] = sum(c.get("cut_cost", 1) for c in group_cuts.get("cuts", []))
        
        logger.debug(f"Grouped {len(cuts)} cuts into {len(grouped)} groups")
        
        return grouped
        
    except Exception as e:
        logger.error(f"Error generating recommendations: {e}")
        raise


def _group_by_severity(cuts: List[Dict]) -> Dict[str, Any]:
    """Group cuts by severity level."""
    severity_map = {
        "CRITICAL": [],
        "HIGH": [],
        "MEDIUM": [],
        "LOW": [],
        "UNKNOWN": []
    }
    
    for cut in cuts:
        severity = cut.get("severity", "UNKNOWN").upper()
        if severity not in severity_map:
            severity = "UNKNOWN"
        severity_map[severity].append(cut)
    
    # Convert to structured format
    return {
        severity: {
            "cuts": cuts,
            "count": len(cuts),
            "total_cost": sum(c.get("cut_cost", 1) for c in cuts)
        }
        for severity, cuts in severity_map.items()
        if cuts
    }


def _group_by_cost(cuts: List[Dict]) -> Dict[str, Any]:
    """Group cuts by remediation cost."""
    cost_map = {"escalation": [], "trust_policy": []}
    
    for cut in cuts:
        if cut.get("relationship") == "CAN_ESCALATE":
            cost_map["escalation"].append(cut)
        else:
            cost_map["trust_policy"].append(cut)
    
    return {
        cost_type: {
            "cuts": cuts,
            "count": len(cuts),
            "total_cost": sum(c.get("cut_cost", 1) for c in cuts)
        }
        for cost_type, cuts in cost_map.items()
        if cuts
    }


def _group_by_type(cuts: List[Dict]) -> Dict[str, Any]:
    """Group cuts by relationship type."""
    type_map = {}
    
    for cut in cuts:
        rel_type = cut.get("relationship", "UNKNOWN")
        if rel_type not in type_map:
            type_map[rel_type] = []
        type_map[rel_type].append(cut)
    
    return {
        rel_type: {
            "cuts": cuts,
            "count": len(cuts),
            "total_cost": sum(c.get("cut_cost", 1) for c in cuts)
        }
        for rel_type, cuts in type_map.items()
    }


def _calculate_group_priority(group_key: str, group_by: str) -> int:
    """Calculate priority score for a group (higher = more important)."""
    if group_by == "severity":
        severity_priority = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2, "UNKNOWN": 1}
        return severity_priority.get(group_key, 0)
    
    elif group_by == "cost":
        # Escalation cuts are cheaper/easier, so higher priority to do first
        cost_priority = {"escalation": 10, "trust_policy": 5}
        return cost_priority.get(group_key, 0)
    
    elif group_by == "type":
        # CAN_ESCALATE is more impactful, so higher priority
        type_priority = {"CAN_ESCALATE": 10, "CAN_ASSUME": 5}
        return type_priority.get(group_key, 0)
    
    return 0
