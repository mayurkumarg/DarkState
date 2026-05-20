"""
Attack path analysis — production-scale Python BFS approach.

Architecture decision:
  Neo4j is used ONLY as an edge store (one O(E) fetch per request).
  All graph traversal runs in Python with a priority-queue Dijkstra.

Why not Cypher variable-length paths (*1..N)?
  Cypher enumerates every possible path before filtering — O(E^N) worst case.
  With 1,000+ nodes and depth 8 that never returns.
  Python BFS/Dijkstra is O((V+E) log V) — linear in graph size, scales to
  100k+ nodes with no timeout risk.
"""

import heapq
from collections import defaultdict
from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import CAN_ASSUME_EFFORT, get_method

MAX_DEPTH = 8   # hops limit applied in Python BFS — safe at any graph size


# ── Edge fetch ────────────────────────────────────────────────────────────────

def _fetch_edges(scenario_name: str = None) -> list[dict]:
    """Single O(E) query — returns all CAN_ASSUME/CAN_ESCALATE edges."""
    params = {}
    if scenario_name:
        params["scenario_name"] = scenario_name
        sc_match    = "MATCH (sc:Scenario {name: $scenario_name})"
        scope_where = "WHERE (sc)-[:CONTAINS]->(a) AND (sc)-[:CONTAINS]->(b)"
    else:
        sc_match    = ""
        scope_where = ""

    query = f"""
    {sc_match}
    MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
    {scope_where}
    RETURN
        a.name AS src,
        b.name AS dst,
        type(r)           AS edge_type,
        r.method_id       AS method_id,
        r.method_name     AS method_name,
        r.permissions     AS permissions,
        r.severity        AS severity,
        r.effort_score    AS effort_score,
        labels(a)         AS src_labels,
        labels(b)         AS dst_labels
    """
    return [dict(r) for r in neo4j_db.run_query(query, params)]


def _fetch_user_exists(username: str, scenario_name: str = None) -> bool:
    params = {"username": username}
    if scenario_name:
        params["scenario_name"] = scenario_name
        query = """
        MATCH (sc:Scenario {name: $scenario_name})-[:CONTAINS]->(u {name: $username})
        RETURN count(u) AS n
        """
    else:
        query = "MATCH (u {name: $username}) RETURN count(u) AS n"
    rows = neo4j_db.run_query(query, params)
    return bool(rows and rows[0]["n"] > 0)


# ── In-memory graph ───────────────────────────────────────────────────────────

def _build_adjacency(edges: list[dict]):
    """
    adj[node] = list of (neighbour, edge_meta_dict)
    """
    adj = defaultdict(list)
    for e in edges:
        cost = (e.get("effort_score") or 3) if e["edge_type"] == "CAN_ESCALATE" else CAN_ASSUME_EFFORT
        adj[e["src"]].append({
            "to":           e["dst"],
            "edge_type":    e["edge_type"],
            "method_id":    e.get("method_id"),
            "method_name":  e.get("method_name"),
            "permissions":  e.get("permissions") or [],
            "severity":     e.get("severity"),
            "effort_score": cost,
            "dst_labels":   e.get("dst_labels") or [],
        })
    return adj


# ── Dijkstra — cheapest path from source to every reachable Role ──────────────

def _dijkstra(adj: dict, source: str, target_node: str = None) -> dict:
    """
    Priority-queue Dijkstra.  O((V+E) log V).
    Returns {node: (total_effort, path_steps)} for each reachable Role node.
    path_steps: list of step dicts compatible with _build_path().
    """
    counter = 0  # tiebreaker so heapq never compares steps lists
    # (effort, counter, depth, node, steps_so_far, visited_set)
    heap    = [(0, counter, 0, source, [], frozenset([source]))]
    best    = {}   # node -> min effort seen
    results = {}   # role_name -> (effort, steps)

    while heap:
        effort, _, depth, node, steps, visited = heapq.heappop(heap)

        if node in best and best[node] <= effort:
            continue
        best[node] = effort

        if node != source:
            want_node = (target_node is None or target_node == "any" or node == target_node)
            if want_node and (node not in results or results[node][0] > effort):
                results[node] = (effort, list(steps))

        if depth >= MAX_DEPTH:
            continue

        for edge in adj.get(node, []):
            nxt = edge["to"]
            if nxt in visited:
                continue
            new_effort = effort + edge["effort_score"]
            new_steps  = steps + [{"from": node, **edge}]
            counter   += 1
            heapq.heappush(heap, (new_effort, counter, depth + 1, nxt, new_steps, visited | {nxt}))

    return results


# ── Path builder ──────────────────────────────────────────────────────────────

def _build_path(target: str, effort: int, steps: list) -> dict:
    nodes = [steps[0]["from"]] + [s["to"] for s in steps] if steps else [target]

    formatted_steps = []
    for s in steps:
        step = {
            "from":       s["from"],
            "to":         s["to"],
            "edge_type":  s["edge_type"],
            "effort_score": s["effort_score"],
        }
        if s["edge_type"] == "CAN_ESCALATE":
            method_id = s.get("method_id")
            if not s.get("method_name") and method_id:
                meta = get_method(method_id) or {}
                s["method_name"]  = meta.get("name", "Unknown method")
                s["permissions"]  = meta.get("permissions", [])
                s["severity"]     = meta.get("severity", "UNKNOWN")
            step["method_id"]   = method_id
            step["method_name"] = s.get("method_name") or "Unknown method"
            step["permissions"] = s.get("permissions") or []
            step["severity"]    = s.get("severity") or "UNKNOWN"
        formatted_steps.append(step)

    hops = len(steps)
    escalation_severities = [
        s["severity"] for s in formatted_steps
        if s["edge_type"] == "CAN_ESCALATE" and s.get("severity")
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

    return {
        "path":         " → ".join(nodes),
        "target":       target,
        "hops":         hops,
        "effort_score": effort,
        "risk":         risk,
        "steps":        formatted_steps,
    }


# ── Public API ────────────────────────────────────────────────────────────────

def get_attack_paths(
    username: str,
    scenario_name: str = None,
    target_node: str = None,
    page: int = 1,
    page_size: int = 20,
):
    """
    Find privilege escalation paths from a user, sorted by effort.

    Production-scale algorithm:
      1. Fetch all CAN_ASSUME/CAN_ESCALATE edges in one O(E) query.
      2. Build in-memory adjacency list.
      3. Dijkstra from username — O((V+E) log V), scales to 100k+ nodes.
      4. One minimum-effort path per target role.
      5. Paginate results.
    """
    edges = _fetch_edges(scenario_name)

    if not edges:
        return _empty(username, target_node, page, page_size)

    adj     = _build_adjacency(edges)
    results = _dijkstra(adj, username, target_node if target_node != "any" else None)

    if not results:
        return _empty(username, target_node, page, page_size)

    all_paths = [
        _build_path(role, effort, steps)
        for role, (effort, steps) in results.items()
    ]
    all_paths.sort(key=lambda p: p["effort_score"])

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
    overall_risk  = max(all_paths, key=lambda p: severity_rank.get(p["risk"], 0))["risk"]

    total      = len(all_paths)
    start      = (page - 1) * page_size
    page_paths = all_paths[start:start + page_size]

    return {
        "username":    username,
        "paths":       page_paths,
        "total_paths": total,
        "risk_level":  overall_risk,
        "page":        page,
        "page_size":   page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }


def _empty(username, target_node, page, page_size):
    return {
        "username":    username,
        "paths":       [],
        "total_paths": 0,
        "risk_level":  "NONE",
        "page":        page,
        "page_size":   page_size,
        "message":     f"No attack paths found from {username} to {target_node or 'any role'}",
    }
