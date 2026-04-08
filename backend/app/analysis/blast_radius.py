from app.database.neo4j_connection import neo4j_db


def get_blast_radius(username: str):
    """
    Calculate how dangerous a compromised identity is.
    Returns a numeric blast radius score and risk level.
    """

    # Find all reachable nodes
    query_reachable = """
    MATCH (u {name: $username})-[:CAN_ASSUME*]->(n)
    RETURN n.name AS name, labels(n) AS labels
    """

    # Find hops to AdminRole
    query_hops = """
    MATCH path = shortestPath(
        (u {name: $username})-[:CAN_ASSUME*]->(r:Role {name: 'AdminRole'})
    )
    RETURN length(path) AS hops
    """

    reachable = neo4j_db.run_query(query_reachable, {"username": username})
    hops_result = neo4j_db.run_query(query_hops, {"username": username})

    reachable_roles = []
    reachable_resources = []

    for node in reachable:
        labels = node["labels"]
        name = node["name"]
        if "Role" in labels:
            reachable_roles.append(name)
        elif "Resource" in labels:
            reachable_resources.append(name)

    admin_reachable = "AdminRole" in reachable_roles
    hops_to_admin = hops_result[0]["hops"] if hops_result else None

    # Scoring formula
    score = 0
    score += len(reachable_roles) * 15
    score += len(reachable_resources) * 25
    if admin_reachable:
        score += 50
    if hops_to_admin is not None and hops_to_admin <= 2:
        score += 10

    score = min(score, 100)

    if score <= 30:
        risk_level = "LOW"
    elif score <= 60:
        risk_level = "MEDIUM"
    elif score <= 85:
        risk_level = "HIGH"
    else:
        risk_level = "CRITICAL"

    return {
        "identity": username,
        "reachable_roles": reachable_roles,
        "reachable_resources": reachable_resources,
        "blast_radius_score": score,
        "risk_level": risk_level,
        "hops_to_admin": hops_to_admin,
        "total_reachable_nodes": len(reachable_roles) + len(reachable_resources)
    }
