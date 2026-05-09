from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import CAN_ASSUME_EFFORT, get_method

# Maximum traversal depth — prevents memory exhaustion on dense enterprise graphs.
# 15 hops covers every realistic multi-hop escalation chain with headroom to spare.
MAX_DEPTH = 15


def get_attack_paths(username: str, scenario_name: str = None):
    """
    Find all privilege escalation paths from a user to AdminRole.
    When scenario_name is provided, scopes the search to nodes that belong
    to that scenario (matched via the `scenario` property on each node).
    """
    params = {"username": username}

    if scenario_name:
        params["scenario_name"] = scenario_name
        user_match  = "(u:User {name: $username, scenario: $scenario_name})"
        admin_match = "(r:Role {name: 'AdminRole', scenario: $scenario_name})"
    else:
        user_match  = "(u:User {name: $username})"
        admin_match = "(r:Role {name: 'AdminRole'})"

    query = f"""
    MATCH path = allShortestPaths(
        {user_match}-[:CAN_ASSUME|CAN_ESCALATE*1..{MAX_DEPTH}]->{admin_match}
    )
    WHERE ALL(i IN range(0, size(relationships(path))-1) WHERE
        type(relationships(path)[i]) <> 'CAN_ESCALATE'
        OR nodes(path)[i].allowed_permissions IS NULL
        OR ALL(p IN relationships(path)[i].permissions
               WHERE p IN nodes(path)[i].allowed_permissions)
    )
    RETURN
        [node in nodes(path) | node.name] AS path_nodes,
        [rel  in relationships(path) | {{
            edge_type:   type(rel),
            method_id:   rel.method_id,
            method_name: rel.method_name,
            permissions: rel.permissions,
            severity:    rel.severity,
            effort_score: rel.effort_score
        }}] AS path_rels,
        length(path) AS hops
    """

    results = neo4j_db.run_query(query, params)

    if not results:
        return {
            "username":    username,
            "paths":       [],
            "total_paths": 0,
            "risk_level":  "NONE",
            "message":     f"No attack paths found from {username} to AdminRole",
        }

    paths = []
    for row in results:
        nodes = row["path_nodes"]
        rels  = row["path_rels"]
        hops  = row["hops"]

        total_effort = 0
        steps = []

        for i, rel in enumerate(rels):
            edge_type = rel["edge_type"]
            step = {
                "from":      nodes[i],
                "to":        nodes[i + 1],
                "edge_type": edge_type,
            }

            if edge_type == "CAN_ESCALATE":
                method_id = rel.get("method_id")
                # effort_score is stored on the edge at build time; fall back to registry
                edge_effort = rel.get("effort_score")
                if not edge_effort and method_id:
                    edge_effort = get_method(method_id).get("effort_score", 3)
                edge_effort = edge_effort or 3

                step["method_id"]    = method_id
                step["method_name"]  = rel.get("method_name", "Unknown method")
                step["permissions"]  = rel.get("permissions") or []
                step["severity"]     = rel.get("severity", "UNKNOWN")
                step["effort_score"] = edge_effort
            else:
                edge_effort = CAN_ASSUME_EFFORT
                step["effort_score"] = edge_effort

            total_effort += edge_effort
            steps.append(step)

        # Risk: driven by worst CAN_ESCALATE severity in this path
        escalation_severities = [
            s["severity"] for s in steps if s["edge_type"] == "CAN_ESCALATE"
        ]
        if "CRITICAL" in escalation_severities:
            risk = "CRITICAL"
        elif "HIGH" in escalation_severities:
            risk = "HIGH"
        elif escalation_severities:
            risk = "MEDIUM"
        elif hops <= 1:
            risk = "CRITICAL"
        elif hops == 2:
            risk = "HIGH"
        elif hops == 3:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        paths.append({
            "path":         " → ".join(nodes),
            "hops":         hops,
            "effort_score": total_effort,
            "risk":         risk,
            "steps":        steps,
        })

    # Sort by effort_score ascending — easiest attack path surfaces first
    paths.sort(key=lambda p: p["effort_score"])

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
    overall_risk = max(paths, key=lambda p: severity_rank.get(p["risk"], 0))["risk"]

    return {
        "username":    username,
        "paths":       paths,
        "total_paths": len(paths),
        "risk_level":  overall_risk,
    }
