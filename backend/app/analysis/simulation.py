from app.database.neo4j_connection import neo4j_db
from app.analysis.attack_paths import get_attack_paths


def simulate_permission_change(from_node: str, to_node: str):
    """
    Test a hypothetical permission change before deploying it.
    Temporarily adds the edge, checks for new attack paths, then removes it.
    """

    # Step 1 — Get all current attack paths (baseline)
    query_all_paths = """
    MATCH path = allShortestPaths(
        (u:User)-[:CAN_ASSUME*]->(r:Role {name: 'AdminRole'})
    )
    RETURN [node in nodes(path) | node.name] AS path_nodes
    """
    baseline_results = neo4j_db.run_query(query_all_paths)
    baseline_paths = set(
        " → ".join(row["path_nodes"]) for row in baseline_results
    )

    # Step 2 — Temporarily add the hypothetical edge
    add_query = """
    MATCH (a {name: $from_node}), (b {name: $to_node})
    MERGE (a)-[r:CAN_ASSUME {temp: true}]->(b)
    """
    neo4j_db.run_query(add_query, {"from_node": from_node, "to_node": to_node})

    # Step 3 — Run attack paths again on modified graph
    new_results = neo4j_db.run_query(query_all_paths)
    new_paths = set(
        " → ".join(row["path_nodes"]) for row in new_results
    )

    # Step 4 — Find newly introduced paths
    introduced = list(new_paths - baseline_paths)

    # Step 5 — Remove the temporary edge
    remove_query = """
    MATCH (a {name: $from_node})-[r:CAN_ASSUME {temp: true}]->(b {name: $to_node})
    DELETE r
    """
    neo4j_db.run_query(remove_query, {"from_node": from_node, "to_node": to_node})

    # Step 6 — Assess risk
    if not introduced:
        risk = "NONE"
        recommendation = f"Safe to apply — no new attack paths introduced by {from_node} → {to_node}"
    elif len(introduced) >= 3:
        risk = "CRITICAL"
        recommendation = f"Do NOT apply — introduces {len(introduced)} new attack paths to AdminRole"
    elif len(introduced) >= 1:
        risk = "HIGH"
        recommendation = f"Caution — introduces {len(introduced)} new attack path(s). Review before applying."

    return {
        "simulated_change": f"{from_node} → {to_node}",
        "new_attack_paths": introduced,
        "existing_paths_affected": len(baseline_paths),
        "risk_introduced": risk,
        "recommendation": recommendation
    }
