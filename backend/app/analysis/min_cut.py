from app.database.neo4j_connection import neo4j_db


def get_minimum_cut(target: str = "AdminRole"):
    """
    Find the minimum set of edges (permissions) to remove to
    eliminate all attack paths to the target role.

    Uses greedy weighted set cover:
    1. Find all attack paths to target
    2. For each edge, count how many paths pass through it
    3. Greedily pick the edge covering the most paths
    4. Repeat until all paths are eliminated
    """

    # Get all attack paths to target
    query = """
    MATCH path = (u:User)-[:CAN_ASSUME*]->(r:Role {name: $target})
    RETURN [node in nodes(path) | node.name] AS path_nodes
    """

    results = neo4j_db.run_query(query, {"target": target})

    if not results:
        return {
            "target": target,
            "total_attack_paths": 0,
            "minimum_cut": [],
            "cut_size": 0,
            "explanation": f"No attack paths found to {target}. Nothing to cut."
        }

    # Build list of paths as edge sets
    all_paths = []
    for row in results:
        nodes = row["path_nodes"]
        edges = []
        for i in range(len(nodes) - 1):
            edges.append((nodes[i], nodes[i + 1]))
        all_paths.append({
            "path_str": " → ".join(nodes),
            "edges": edges
        })

    total_paths = len(all_paths)

    # Count how many paths each edge covers
    edge_coverage = {}
    for path in all_paths:
        for edge in path["edges"]:
            edge_coverage[edge] = edge_coverage.get(edge, 0) + 1

    # Greedy selection
    remaining_paths = all_paths.copy()
    cut_edges = []

    while remaining_paths:
        # Recount coverage on remaining paths
        coverage = {}
        for path in remaining_paths:
            for edge in path["edges"]:
                coverage[edge] = coverage.get(edge, 0) + 1

        if not coverage:
            break

        # Pick edge that covers the most remaining paths
        best_edge = max(coverage, key=lambda e: coverage[e])
        paths_eliminated = coverage[best_edge]

        cut_edges.append({
            "from": best_edge[0],
            "to": best_edge[1],
            "relationship": "CAN_ASSUME",
            "paths_eliminated": paths_eliminated
        })

        # Remove all paths that pass through this edge
        remaining_paths = [
            p for p in remaining_paths if best_edge not in p["edges"]
        ]

    cut_size = len(cut_edges)
    explanation = (
        f"Removing {cut_size} permission(s) eliminates all {total_paths} "
        f"attack path(s) to {target}"
    )

    return {
        "target": target,
        "total_attack_paths": total_paths,
        "minimum_cut": cut_edges,
        "cut_size": cut_size,
        "explanation": explanation
    }
