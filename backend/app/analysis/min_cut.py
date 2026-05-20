from collections import defaultdict, deque
from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import get_method

MAX_DEPTH    = 8   # used only for Python BFS reachability count — not Cypher traversal
SUPER_SOURCE = "__SUPER_SOURCE__"
INF          = float("inf")

# Remediation cost per edge type — used as flow capacity.
# Lower cost = algorithm prefers cutting this edge type first.
# CAN_ESCALATE (revoke one IAM permission)     → cost 1
# CAN_ASSUME   (update trust policy + coord)   → cost 3
ESCALATE_COST = 1
ASSUME_COST   = 3


# ── Edmonds-Karp (BFS-based Ford-Fulkerson) ───────────────────────────────────

def _bfs(cap, graph, source, sink, parent):
    """BFS augmenting path search in residual graph. Returns True if sink reachable."""
    visited = {source}
    queue   = deque([source])
    while queue:
        u = queue.popleft()
        for v in graph[u]:
            if v not in visited and cap[u][v] > 0:
                visited.add(v)
                parent[v] = u
                if v == sink:
                    return True
                queue.append(v)
    return False


def _edmonds_karp(cap, graph, source, sink):
    """
    Exact max-flow via Edmonds-Karp O(VE²).
    Modifies cap in-place (it becomes the residual graph after completion).
    Returns the max-flow value (= min-cut cost by max-flow min-cut theorem).
    """
    max_flow = 0
    while True:
        parent = {}
        if not _bfs(cap, graph, source, sink, parent):
            break
        # Bottleneck capacity along the augmenting path
        flow = INF
        v    = sink
        while v != source:
            u    = parent[v]
            flow = min(flow, cap[u][v])
            v    = u
        # Update residual capacities
        v = sink
        while v != source:
            u         = parent[v]
            cap[u][v] -= flow
            cap[v][u] += flow
            v          = u
        max_flow += flow
    return max_flow


def _reachable_from(cap, graph, source) -> set:
    """BFS in residual graph — finds all nodes reachable from source."""
    visited = set()
    queue   = deque([source])
    while queue:
        u = queue.popleft()
        if u in visited:
            continue
        visited.add(u)
        for v in graph[u]:
            if cap[u][v] > 0 and v not in visited:
                queue.append(v)
    return visited


def _find_min_cut_edges(orig_cap, residual_cap, graph, source, mid_map: dict) -> list:
    """
    After Edmonds-Karp, the min-cut edges are those that cross from the
    reachable set (S) to the unreachable set (T) in the residual graph.

    mid_map: virtual-node → (real_src, real_dst) for antiparallel-split edges.
    Virtual nodes are transparent — a cut on (u, mid) or (mid, v) is reported
    as the original (real_src, real_dst) edge.
    """
    S   = _reachable_from(residual_cap, graph, source)
    cut = []
    seen = set()
    for u in S:
        for v in graph[u]:
            if v not in S and orig_cap[u][v] > 0:
                # Resolve virtual mid-nodes back to the original edge
                if v in mid_map:
                    real_edge = mid_map[v]
                elif u in mid_map:
                    real_edge = mid_map[u]
                else:
                    real_edge = (u, v)
                if real_edge not in seen:
                    seen.add(real_edge)
                    cut.append(real_edge)
    return cut


# ── Build capacity graph ──────────────────────────────────────────────────────

def _build_graph(edges, users):
    """
    Directed capacity graph for Edmonds-Karp.

    Capacity = remediation cost:
      CAN_ESCALATE → 1  (revoke permission — cheap)
      CAN_ASSUME   → 3  (trust policy change — expensive)

    A virtual SUPER_SOURCE with ∞-capacity edges to every user lets us
    solve the multi-source single-sink min-cut in one pass.

    Antiparallel edges (A→B and B→A both real) are split through a virtual
    middle node so the residual backward channel for A→B never overlaps the
    real forward capacity of B→A.  Without this, Edmonds-Karp inflates B→A
    capacity during augmentation and produces incorrect min-cut values.
    """
    cap   = defaultdict(lambda: defaultdict(float))
    graph = defaultdict(set)

    # Pre-scan to detect antiparallel pairs
    real_edges = set((e["from"], e["to"]) for e in edges)

    for user in users:
        cap[SUPER_SOURCE][user] = INF
        graph[SUPER_SOURCE].add(user)
        graph[user].add(SUPER_SOURCE)

    # mid_map: virtual-node name → (real_src, real_dst)
    mid_map = {}

    for e in edges:
        u    = e["from"]
        v    = e["to"]
        cost = ESCALATE_COST if e["edge_type"] == "CAN_ESCALATE" else ASSUME_COST

        if (v, u) in real_edges:
            # Antiparallel pair: split u→v via a virtual mid-node.
            # cap[u→mid] = cap[mid→v] = cost; residual goes u←mid←v separately.
            mid = f"__mid__{u}__{v}__"
            mid_map[mid] = (u, v)
            cap[u][mid]  += cost
            cap[mid][v]  += cost
            graph[u].add(mid)
            graph[mid].add(u)
            graph[mid].add(v)
            graph[v].add(mid)
        else:
            cap[u][v] += cost
            graph[u].add(v)
            graph[v].add(u)   # reverse edge for residual graph

    return cap, graph, mid_map


# ── Helper: IAM fix command ───────────────────────────────────────────────────

def _can_assume_fix(src: str, dst: str) -> str:
    return (
        f"aws iam update-assume-role-policy --role-name {dst} "
        f"--policy-document '{{\"Version\":\"2012-10-17\",\"Statement\":[]}}' "
        f"# remove {src} from the trust policy of {dst}"
    )


# ── Main entry point ─────────────────────────────────────────────────────────

def get_minimum_cut(target: str = "AdminRole", scenario_name: str = None):
    """
    Exact minimum-cost edge cut to disconnect ALL users from the target role.

    Algorithm: Edmonds-Karp max-flow → min-cut (max-flow min-cut theorem).

    Why better than greedy set cover:
      • Greedy gives at most ln(n) × optimal. For 500 paths this can mean
        recommending 8 cuts when 5 would suffice.
      • Edmonds-Karp returns the provably optimal (minimum cost) cut set.
      • Edge capacity = remediation cost, so the algorithm naturally prefers
        cutting escalation edges (cost 1) over trust-policy changes (cost 3).
      • Multi-source handled via a virtual super-source — all users considered
        simultaneously, not one at a time.
    """
    params = {"target": target}

    if scenario_name:
        params["scenario_name"] = scenario_name
        sc_match       = "MATCH (sc:Scenario {name: $scenario_name})"
        scope_where    = "WHERE (sc)-[:CONTAINS]->(a) AND (sc)-[:CONTAINS]->(b)"
        user_scope     = "MATCH (sc)-[:CONTAINS]->(u:User)"
        target_scope   = "MATCH (sc)-[:CONTAINS]->(t:Role {name: $target})"
    else:
        sc_match     = ""
        scope_where  = ""
        user_scope   = "MATCH (u:User)"
        target_scope = "MATCH (t:Role {name: $target})"

    # ── Fetch all edges in the scenario subgraph ──────────────────────────────
    edge_query = f"""
    {sc_match}
    MATCH (a)-[r:CAN_ASSUME|CAN_ESCALATE]->(b)
    {scope_where}
    RETURN
        a.name AS from,
        b.name AS to,
        type(r)       AS edge_type,
        r.method_id   AS method_id,
        r.method_name AS method_name,
        r.permissions AS permissions,
        r.severity    AS severity,
        r.effort_score AS effort_score
    """

    # ── Fetch all users in the scenario ───────────────────────────────────────
    user_query = f"""
    {sc_match}
    {user_scope}
    RETURN u.name AS name
    """

    # ── Confirm target exists ─────────────────────────────────────────────────
    target_query = f"""
    {sc_match}
    {target_scope}
    RETURN t.name AS name
    """

    edge_rows   = neo4j_db.run_query(edge_query,   params)
    user_rows   = neo4j_db.run_query(user_query,   params)
    target_rows = neo4j_db.run_query(target_query, params)

    if not target_rows:
        return {
            "target":             target,
            "total_attack_paths": 0,
            "minimum_cut":        [],
            "cut_size":           0,
            "min_cut_cost":       0,
            "explanation":        f"Role '{target}' not found in the selected scenario.",
        }

    if not edge_rows:
        return {
            "target":             target,
            "total_attack_paths": 0,
            "minimum_cut":        [],
            "cut_size":           0,
            "min_cut_cost":       0,
            "explanation":        f"No edges found in scenario. Nothing to cut.",
        }

    edges = [dict(r) for r in edge_rows]
    users = [r["name"] for r in user_rows if r["name"]]

    # Build edge metadata lookup for annotating the cut set
    edge_meta = {(e["from"], e["to"]): e for e in edges}

    # ── Build capacity graph and run Edmonds-Karp ─────────────────────────────
    orig_cap, graph, mid_map = _build_graph(edges, users)

    import copy
    residual_cap = copy.deepcopy(orig_cap)

    min_cut_cost = _edmonds_karp(residual_cap, graph, SUPER_SOURCE, target)
    cut_pairs    = _find_min_cut_edges(orig_cap, residual_cap, graph, SUPER_SOURCE, mid_map)

    # Filter out super-source edges (not real edges)
    cut_pairs = [(u, v) for u, v in cut_pairs if u != SUPER_SOURCE and v != SUPER_SOURCE]

    # ── Annotate cut edges with IAM metadata ──────────────────────────────────
    minimum_cut      = []
    escalation_cuts  = []
    assume_cuts      = []

    for src, dst in cut_pairs:
        meta      = edge_meta.get((src, dst), {})
        edge_type = meta.get("edge_type", "CAN_ASSUME")

        entry = {
            "from":         src,
            "to":           dst,
            "relationship": edge_type,
            "cut_cost":     ESCALATE_COST if edge_type == "CAN_ESCALATE" else ASSUME_COST,
        }

        if edge_type == "CAN_ESCALATE":
            method_id = meta.get("method_id")
            method    = get_method(method_id) if method_id else {}
            entry["method_id"]   = method_id
            entry["method_name"] = meta.get("method_name") or method.get("name", "Unknown method")
            entry["permissions"] = meta.get("permissions") or method.get("permissions", [])
            entry["severity"]    = meta.get("severity") or method.get("severity", "UNKNOWN")
            entry["aws_fix"]     = method.get("aws_fix", f"Revoke {entry['permissions']} from role {src}")
            escalation_cuts.append(entry)
        else:
            entry["aws_fix"] = _can_assume_fix(src, dst)
            assume_cuts.append(entry)

        minimum_cut.append(entry)

    # Sort: escalation cuts first (cheaper), then assume cuts
    minimum_cut     = escalation_cuts + assume_cuts
    cut_size        = len(minimum_cut)
    total_cut_cost  = sum(e["cut_cost"] for e in minimum_cut)

    # Count users who can reach target — BFS in Python on already-fetched edges.
    # Avoids a second Cypher *1..N query which hangs on large graphs.
    adj_fwd = {}
    for e in edges:
        adj_fwd.setdefault(e["from"], []).append(e["to"])

    def _can_reach(src):
        visited = {src}
        stack   = [src]
        while stack:
            n = stack.pop()
            if n == target:
                return True
            for nxt in adj_fwd.get(n, []):
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        return False

    total_paths = sum(1 for u in users if _can_reach(u))

    if not minimum_cut:
        explanation = f"No attack paths found to {target}. Nothing to cut."
    elif not assume_cuts:
        explanation = (
            f"Optimal cut: remove {cut_size} escalation permission(s) "
            f"(total remediation cost: {total_cut_cost}) — "
            f"no trust policy changes needed. "
            f"Eliminates all {total_paths} attack path(s) to {target}."
        )
    else:
        explanation = (
            f"Optimal cut: {len(escalation_cuts)} permission revocation(s) + "
            f"{len(assume_cuts)} trust policy change(s) "
            f"(total remediation cost: {total_cut_cost}). "
            f"Eliminates all {total_paths} attack path(s) to {target}. "
            f"This is the provably minimum-cost solution (Edmonds-Karp)."
        )

    return {
        "target":            target,
        "total_attack_paths": total_paths,
        "escalation_cuts":   escalation_cuts,
        "assume_cuts":       assume_cuts,
        "minimum_cut":       minimum_cut,
        "cut_size":          cut_size,
        "min_cut_cost":      total_cut_cost,
        "explanation":       explanation,
    }
