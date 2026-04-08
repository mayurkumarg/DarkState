from app.database.neo4j_connection import neo4j_db


def get_attack_paths(username: str):
    """
    Find all privilege escalation paths from a user to AdminRole.
    Uses allShortestPaths to catch all routes, not just the shortest one.
    """

    query = """
    MATCH path = allShortestPaths(
        (u:User {name: $username})-[:CAN_ASSUME*]->(r:Role {name: 'AdminRole'})
    )
    RETURN [node in nodes(path) | node.name] AS path_nodes,
           length(path) AS hops
    """

    results = neo4j_db.run_query(query, {"username": username})

    if not results:
        return {
            "username": username,
            "paths": [],
            "total_paths": 0,
            "risk_level": "NONE",
            "message": f"No attack paths found from {username} to AdminRole"
        }

    paths = []
    for row in results:
        hops = row["hops"]

        if hops <= 1:
            risk = "CRITICAL"
        elif hops == 2:
            risk = "HIGH"
        elif hops == 3:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        paths.append({
            "path": " → ".join(row["path_nodes"]),
            "hops": hops,
            "risk": risk
        })

    overall_risk = paths[0]["risk"] if paths else "NONE"

    return {
        "username": username,
        "paths": paths,
        "total_paths": len(paths),
        "risk_level": overall_risk
    }
