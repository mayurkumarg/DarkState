"""
Pareto-Optimized Remediation Strategies

Novelty: Standard min-cut algorithms optimize a single objective (fewest edges removed).
DarkState generates a Pareto frontier of remediation options that trade off two
competing objectives:

  Objective 1 — Risk Reduction:     % of attack paths eliminated
  Objective 2 — Business Disruption: number of legitimate role assumption edges cut

A security team can then choose their operating point on the frontier:
  - "Aggressive": maximum risk reduction, accept more disruption
  - "Conservative": minimum disruption, accept some residual risk
  - "Balanced": Pareto-optimal knee point

Algorithm:
  1. Enumerate candidate edge cuts (each individual edge that appears in any attack path)
  2. For each candidate, compute (risk_reduction, disruption_cost)
  3. Build the Pareto frontier — discard any option dominated by another
  4. Return the full frontier + the three named strategies above

Disruption cost model:
  CAN_ESCALATE edge cut → cost 1 (only removes a dangerous permission)
  CAN_ASSUME edge cut   → cost 3 (breaks a legitimate role assumption chain)
"""

from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import get_method

MAX_DEPTH = 15


def _dominates(a: dict, b: dict) -> bool:
    """Return True if option a Pareto-dominates option b."""
    return (
        a["risk_reduction"] >= b["risk_reduction"]
        and a["disruption_cost"] <= b["disruption_cost"]
        and (
            a["risk_reduction"] > b["risk_reduction"]
            or a["disruption_cost"] < b["disruption_cost"]
        )
    )


def _build_pareto_frontier(options: list) -> list:
    """Filter options to only those on the Pareto frontier."""
    frontier = []
    for opt in options:
        dominated = False
        for other in options:
            if other is not opt and _dominates(other, opt):
                dominated = True
                break
        if not dominated:
            frontier.append(opt)
    return frontier


def get_pareto_remediation(target: str = "AdminRole", scenario_name: str = None):
    """
    Generate a Pareto frontier of remediation strategies.

    Each point on the frontier represents a unique trade-off between
    risk reduction (% attack paths eliminated) and business disruption
    (number of legitimate trust relationships broken).
    """

    params = {"target": target}
    if scenario_name:
        params["scenario_name"] = scenario_name
        target_filter = "{name: $target, scenario: $scenario_name}"
    else:
        target_filter = "{name: $target}"

    query = f"""
    MATCH path = (u:User)-[:CAN_ASSUME|CAN_ESCALATE*1..{MAX_DEPTH}]->(r:Role {target_filter})
    RETURN
        [node in nodes(path) | node.name] AS path_nodes,
        [rel  in relationships(path) | {{
            edge_type:   type(rel),
            method_id:   rel.method_id,
            method_name: rel.method_name,
            permissions: rel.permissions,
            severity:    rel.severity
        }}] AS path_rels
    """

    results = neo4j_db.run_query(query, params)

    if not results:
        return {
            "target": target,
            "total_attack_paths": 0,
            "pareto_frontier": [],
            "strategies": {},
            "message": f"No attack paths to {target}. No remediation needed.",
        }

    # Build path structures
    all_paths = []
    for row in results:
        nodes = row["path_nodes"]
        rels = row["path_rels"]
        edges = []
        for i, rel in enumerate(rels):
            edge_key = (nodes[i], nodes[i + 1])
            edges.append((edge_key, rel))
        all_paths.append({
            "path_str": " → ".join(nodes),
            "edges": edges,
            "edge_keys": [e[0] for e in edges],
        })

    total_paths = len(all_paths)

    # Collect all candidate edges across all paths
    edge_meta = {}
    for path in all_paths:
        for edge_key, rel in path["edges"]:
            if edge_key not in edge_meta:
                edge_meta[edge_key] = rel

    # Score each candidate edge cut
    options = []
    for edge_key, rel in edge_meta.items():
        src, dst = edge_key
        edge_type = rel.get("edge_type", "CAN_ASSUME")

        # How many paths does cutting this edge eliminate?
        paths_eliminated = sum(
            1 for p in all_paths if edge_key in p["edge_keys"]
        )
        risk_reduction = round((paths_eliminated / total_paths) * 100, 1)

        # Disruption cost: CAN_ESCALATE = 1 (permission revoke), CAN_ASSUME = 3 (trust policy change)
        disruption_cost = 1 if edge_type == "CAN_ESCALATE" else 3

        method_id = rel.get("method_id")
        method = get_method(method_id) if method_id else {}

        opt = {
            "from": src,
            "to": dst,
            "edge_type": edge_type,
            "risk_reduction": risk_reduction,
            "paths_eliminated": paths_eliminated,
            "disruption_cost": disruption_cost,
            "severity": rel.get("severity") or method.get("severity", "UNKNOWN"),
        }

        if edge_type == "CAN_ESCALATE":
            opt["method_name"] = rel.get("method_name") or method.get("name", "Unknown")
            opt["permissions"] = rel.get("permissions") or method.get("permissions", [])
            opt["aws_fix"] = method.get("aws_fix", f"Revoke {opt['permissions']} from {src}")
        else:
            opt["aws_fix"] = (
                f"aws iam update-assume-role-policy --role-name {dst} "
                f"--policy-document '{{\"Version\":\"2012-10-17\",\"Statement\":[]}}' "
                f"# remove {src} from trust policy of {dst}"
            )

        options.append(opt)

    # Build Pareto frontier
    frontier = _build_pareto_frontier(options)
    frontier.sort(key=lambda o: (-o["risk_reduction"], o["disruption_cost"]))

    # Named strategies
    strategies = {}

    # Aggressive: highest risk reduction (accept most disruption)
    if frontier:
        strategies["aggressive"] = max(frontier, key=lambda o: o["risk_reduction"])

    # Conservative: lowest disruption (accept least risk reduction)
    if frontier:
        strategies["conservative"] = min(frontier, key=lambda o: o["disruption_cost"])

    # Balanced: maximize risk_reduction / disruption_cost ratio (knee point)
    if frontier:
        def balance_score(o):
            if o["disruption_cost"] == 0:
                return float("inf")
            return o["risk_reduction"] / o["disruption_cost"]
        strategies["balanced"] = max(frontier, key=balance_score)

    return {
        "target": target,
        "total_attack_paths": total_paths,
        "total_candidate_edges": len(options),
        "pareto_frontier": frontier,
        "pareto_frontier_size": len(frontier),
        "strategies": strategies,
        "message": (
            f"Generated {len(frontier)} Pareto-optimal remediation options from "
            f"{len(options)} candidate edge cuts across {total_paths} attack path(s). "
            f"Choose 'aggressive' for max security, 'conservative' for min disruption, "
            f"or 'balanced' for the optimal trade-off point."
        ),
    }
