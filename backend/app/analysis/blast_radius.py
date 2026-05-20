"""
Blast radius analysis — production-scale Python BFS approach.

Architecture decision: same as attack_paths.py.
Fetch all edges once (O(E)), run Dijkstra in Python (O((V+E) log V)).
Never use Cypher variable-length path traversal for analysis.
"""

import heapq
from collections import defaultdict
from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import CAN_ASSUME_EFFORT

MAX_DEPTH = 8   # applied in Python BFS — safe at any graph size

_HIGH_PRIV_KEYWORDS = {
    "admin", "root", "power", "superadmin", "fullaccess",
    "mighty", "owner", "administrator", "privileged", "manager",
}


def _is_high_privilege(name: str) -> bool:
    n = name.lower()
    return any(kw in n for kw in _HIGH_PRIV_KEYWORDS)


# ── Edge fetch ────────────────────────────────────────────────────────────────

def _fetch_edges(scenario_name: str = None) -> list[dict]:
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
        type(r)        AS edge_type,
        r.effort_score AS effort_score,
        labels(b)      AS dst_labels
    """
    return [dict(r) for r in neo4j_db.run_query(query, params)]


def _fetch_resources(scenario_name: str = None) -> list[dict]:
    """Resources reachable via HAS_ACCESS from roles."""
    params = {}
    if scenario_name:
        params["scenario_name"] = scenario_name
        sc_match    = "MATCH (sc:Scenario {name: $scenario_name})"
        scope_where = "WHERE (sc)-[:CONTAINS]->(role) AND (sc)-[:CONTAINS]->(res)"
    else:
        sc_match    = ""
        scope_where = ""

    query = f"""
    {sc_match}
    MATCH (role:Role)-[:HAS_ACCESS]->(res:Resource)
    {scope_where}
    RETURN role.name AS role_name, res.name AS res_name
    """
    rows = neo4j_db.run_query(query, params)
    return [dict(r) for r in rows]


# ── In-memory Dijkstra ────────────────────────────────────────────────────────

def _dijkstra_min_effort(edges: list[dict], source: str) -> dict:
    """
    Returns {node: min_effort} for all nodes reachable from source.
    O((V+E) log V).
    """
    adj = defaultdict(list)
    for e in edges:
        cost = (e.get("effort_score") or 3) if e["edge_type"] == "CAN_ESCALATE" else CAN_ASSUME_EFFORT
        adj[e["src"]].append((e["dst"], cost))

    counter = 0  # tiebreaker for heapq
    heap = [(0, counter, 0, source, frozenset([source]))]
    best = {}

    while heap:
        effort, _, depth, node, visited = heapq.heappop(heap)
        if node in best:
            continue
        best[node] = effort
        if depth >= MAX_DEPTH:
            continue
        for nxt, cost in adj.get(node, []):
            if nxt not in visited and nxt not in best:
                counter += 1
                heapq.heappush(heap, (effort + cost, counter, depth + 1, nxt, visited | {nxt}))

    return best   # node -> min_effort (excludes source itself)


# ── Public API ────────────────────────────────────────────────────────────────

def get_blast_radius(username: str, scenario_name: str = None):
    """
    Effort-weighted blast radius — O((V+E) log V), scales to 100k+ nodes.

    Score formula (0–100):
      A. Effort-weighted reach  (max 50): Σ importance/min_effort
      B. High-privilege proximity (max 40): based on min effort to closest admin node
      C. Resource exposure (max 10): Σ 1/min_effort for reachable resources
    """
    edges     = _fetch_edges(scenario_name)
    resources = _fetch_resources(scenario_name)

    if not edges:
        return _empty_result(username)

    # role→set of resources it exposes
    role_resources = defaultdict(set)
    for r in resources:
        role_resources[r["role_name"]].add(r["res_name"])

    # Dijkstra from username
    reachable = _dijkstra_min_effort(edges, username)

    # Separate roles from users in reachable set
    # (nodes reachable that are roles — identify by presence in dst_labels)
    dst_label_map = {e["dst"]: e.get("dst_labels") or [] for e in edges}
    src_label_map = {e["src"]: [] for e in edges}  # sources could be users or roles

    roles     = []   # (name, min_effort)
    resources_reached = {}  # res_name -> min_effort

    for node, min_effort in reachable.items():
        labels = dst_label_map.get(node, [])
        if "Role" in labels:
            roles.append((node, min_effort))
            # Resources via this role
            for res in role_resources.get(node, set()):
                if res not in resources_reached or resources_reached[res] > min_effort:
                    resources_reached[res] = min_effort
        elif "User" not in labels and node != username:
            # Unknown label — treat as role if it has downstream edges
            roles.append((node, min_effort))

    if not roles and not resources_reached:
        return _empty_result(username)

    role_names     = [r[0] for r in roles]
    resource_names = list(resources_reached.keys())

    # ── Component A: Effort-weighted reach (max 50) ───────────────────────────
    weighted_reach = 0.0
    for name, effort in roles:
        importance     = 3.0 if _is_high_privilege(name) else 1.0
        weighted_reach += importance / max(effort, 1)

    REACH_REF    = 30.0
    breadth_score = min(int((weighted_reach / REACH_REF) * 50), 50)

    # ── Component B: High-privilege proximity (max 40) ────────────────────────
    high_priv_efforts = [e for n, e in roles if _is_high_privilege(n)]
    if high_priv_efforts:
        min_effort_to_highpriv = min(high_priv_efforts)
        proximity_score = max(5, 40 - (min_effort_to_highpriv - 1) * 5)
    else:
        proximity_score = 0

    # ── Component C: Resource exposure (max 10) ───────────────────────────────
    weighted_resources = sum(1.0 / max(e, 1) for e in resources_reached.values())
    resource_score     = min(int(weighted_resources * 2), 10)

    # ── Final score ───────────────────────────────────────────────────────────
    score = min(breadth_score + proximity_score + resource_score, 100)

    if score > 70:
        risk_level = "CRITICAL"
    elif score > 50:
        risk_level = "HIGH"
    elif score > 25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    closest_highpriv = None
    if high_priv_efforts:
        min_e = min(high_priv_efforts)
        closest_highpriv = next(n for n, e in roles if _is_high_privilege(n) and e == min_e)

    return {
        "identity":               username,
        "reachable_roles":        role_names,
        "reachable_resources":    resource_names,
        "blast_radius_score":     score,
        "risk_level":             risk_level,
        "closest_highpriv_role":  closest_highpriv,
        "min_effort_to_highpriv": min(high_priv_efforts) if high_priv_efforts else None,
        "total_reachable_nodes":  len(role_names) + len(resource_names),
        "score_breakdown": {
            "breadth_score":      breadth_score,
            "proximity_score":    proximity_score,
            "resource_score":     resource_score,
            "weighted_reach_raw": round(weighted_reach, 2),
        },
    }


def _empty_result(username: str) -> dict:
    return {
        "identity":               username,
        "reachable_roles":        [],
        "reachable_resources":    [],
        "blast_radius_score":     0,
        "risk_level":             "LOW",
        "closest_highpriv_role":  None,
        "min_effort_to_highpriv": None,
        "total_reachable_nodes":  0,
        "score_breakdown": {
            "breadth_score":      0,
            "proximity_score":    0,
            "resource_score":     0,
            "weighted_reach_raw": 0.0,
        },
    }
