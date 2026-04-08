from app.database.neo4j_connection import neo4j_db


def get_attack_paths_for_scenario(scenario_name: str) -> set:
    """
    Get all CAN_ASSUME attack paths that belong to a given scenario.
    Returns a set of path strings like "DevUser → SupportRole → AdminRole".
    """

    query = """
    MATCH (s:Scenario {name: $scenario_name})-[:CONTAINS]->(u:User)
    MATCH path = (u)-[:CAN_ASSUME*]->(r:Role {name: 'AdminRole'})
    WHERE ALL(n in nodes(path) WHERE
        (n:User AND (s)-[:CONTAINS]->(n)) OR
        (n:Role AND (s)-[:CONTAINS]->(n))
    )
    RETURN [node in nodes(path) | node.name] AS path_nodes
    """

    results = neo4j_db.run_query(query, {"scenario_name": scenario_name})
    return set(" → ".join(row["path_nodes"]) for row in results)


def compute_delta(baseline_scenario: str, updated_scenario: str):
    """
    Compare two scenarios and return the attack surface delta.
    """

    paths_a = get_attack_paths_for_scenario(baseline_scenario)
    paths_b = get_attack_paths_for_scenario(updated_scenario)

    new_paths = list(paths_b - paths_a)
    resolved_paths = list(paths_a - paths_b)
    net_change = len(new_paths) - len(resolved_paths)
    regression = net_change > 0

    if regression:
        summary = f"{len(new_paths)} new attack path(s) introduced, {len(resolved_paths)} resolved. Security REGRESSED."
    elif net_change < 0:
        summary = f"{len(resolved_paths)} attack path(s) resolved, {len(new_paths)} new. Security IMPROVED."
    else:
        summary = "No change in attack surface between scenarios."

    return {
        "baseline_scenario": baseline_scenario,
        "updated_scenario": updated_scenario,
        "new_paths": new_paths,
        "resolved_paths": resolved_paths,
        "net_change": net_change,
        "regression": regression,
        "summary": summary
    }
