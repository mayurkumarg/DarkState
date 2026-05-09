from app.database.neo4j_connection import neo4j_db


def get_blast_radius(username: str, scenario_name: str = None):
    """
    Calculate how dangerous a compromised identity is.
    Score is always 0–100.  Three components with explicit maximums:

      Component A — Reach breadth    (max 45 pts)
        min(unique_reachable_nodes × 1.8, 45)
        Rewards reaching more of the graph.

      Component B — Admin proximity  (max 45 pts)
        max(5, 45 − (hops_to_admin − 1) × 5)  if AdminRole reachable
        1 hop → 45 pts,  2 → 40,  3 → 35,  4 → 30,
        5 → 25,          6 → 20,  7 → 15,  8 → 10, 9+ → 5
        Closer distance = bigger penalty for the org.

      Component C — Sensitive resource exposure  (max 10 pts)
        min(unique_resources, 10)
        Each reachable resource adds 1 pt, capped at 10.

    Total max = 45 + 45 + 10 = 100  (cannot exceed)

    Risk levels:
      CRITICAL : score > 70
      HIGH     : score > 50
      MEDIUM   : score > 25
      LOW      : score ≤ 25
    """

    params = {"username": username}
    if scenario_name:
        params["scenario_name"] = scenario_name
        u_filter     = "{name: $username, scenario: $scenario_name}"
        admin_filter = "{name: 'AdminRole', scenario: $scenario_name}"
    else:
        u_filter     = "{name: $username}"
        admin_filter = "{name: 'AdminRole'}"

    query_roles = f"""
    MATCH (u {u_filter})-[:CAN_ASSUME|CAN_ESCALATE*]->(n:Role)
    RETURN DISTINCT n.name AS name
    """

    query_resources = f"""
    MATCH (u {u_filter})-[:CAN_ASSUME|CAN_ESCALATE*]->(role:Role)-[:HAS_ACCESS]->(res:Resource)
    RETURN DISTINCT res.name AS name
    """

    query_hops = f"""
    MATCH path = shortestPath(
        (u {u_filter})-[:CAN_ASSUME|CAN_ESCALATE*]->(r:Role {admin_filter})
    )
    RETURN length(path) AS hops
    """

    roles_result     = neo4j_db.run_query(query_roles,     params)
    resources_result = neo4j_db.run_query(query_resources, params)
    hops_result      = neo4j_db.run_query(query_hops,      params)

    reachable_roles     = [row["name"] for row in roles_result]
    reachable_resources = [row["name"] for row in resources_result]

    unique_roles     = len(reachable_roles)
    unique_resources = len(reachable_resources)
    unique_total     = unique_roles + unique_resources

    admin_reachable = "AdminRole" in reachable_roles
    hops_to_admin   = hops_result[0]["hops"] if hops_result else None

    # ── Component A: Reach breadth (max 45) ──────────────────────────────────
    breadth_score = min(int(unique_total * 1.8), 45)

    # ── Component B: Admin proximity (max 45) ─────────────────────────────────
    if admin_reachable and hops_to_admin:
        proximity_score = max(5, 45 - (hops_to_admin - 1) * 5)
    else:
        proximity_score = 0

    # ── Component C: Resource exposure (max 10) ───────────────────────────────
    resource_score = min(unique_resources, 10)

    # ── Final score (guaranteed 0–100) ────────────────────────────────────────
    score = breadth_score + proximity_score + resource_score

    # ── Risk level ────────────────────────────────────────────────────────────
    if score > 70:
        risk_level = "CRITICAL"
    elif score > 50:
        risk_level = "HIGH"
    elif score > 25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "identity": username,
        "reachable_roles": reachable_roles,
        "reachable_resources": reachable_resources,
        "blast_radius_score": score,
        "risk_level": risk_level,
        "hops_to_admin": hops_to_admin,
        "total_reachable_nodes": unique_total,
        "score_breakdown": {
            "breadth_score": breadth_score,
            "proximity_score": proximity_score,
            "resource_score": resource_score,
        }
    }
