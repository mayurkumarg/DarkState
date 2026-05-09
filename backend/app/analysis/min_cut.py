from app.database.neo4j_connection import neo4j_db
from app.parsers.escalation_registry import get_method

MAX_DEPTH = 15


def _can_assume_fix(from_node: str, to_node: str) -> str:
    return (
        f"aws iam update-assume-role-policy --role-name {to_node} "
        f"--policy-document '{{\"Version\":\"2012-10-17\",\"Statement\":[]}}' "
        f"# remove {from_node} from the trust policy of {to_node}"
    )


def _greedy_cut(remaining_paths: list, edge_type_filter: str = None,
                prefer_target_adjacent: bool = False) -> list:
    """
    Run one pass of greedy weighted set cover on remaining_paths.

    edge_type_filter:
      "CAN_ESCALATE" → only consider escalation edges as candidates
      None           → consider all edges

    prefer_target_adjacent:
      When True (used in Phase 2 for pure CAN_ASSUME chains), break ties by
      preferring the edge whose destination is the target node (AdminRole).
      This is the most surgical cut — it only removes access to the target
      while leaving the rest of the role chain intact for normal business use.
    """
    cut_edges = []

    while remaining_paths:
        coverage      = {}
        edge_meta_map = {}
        # Track whether each edge leads directly to the target (last edge in any path)
        target_adjacent = set()

        for path in remaining_paths:
            last_edge_key = path["edge_keys"][-1] if path["edge_keys"] else None
            for edge_key, rel_meta in path["edges"]:
                if edge_type_filter and rel_meta.get("edge_type") != edge_type_filter:
                    continue
                coverage[edge_key] = coverage.get(edge_key, 0) + 1
                if edge_key not in edge_meta_map:
                    edge_meta_map[edge_key] = rel_meta
                if edge_key == last_edge_key:
                    target_adjacent.add(edge_key)

        if not coverage:
            break   # no eligible edges can cover remaining paths in this phase

        max_coverage = max(coverage.values())

        if prefer_target_adjacent:
            # Among edges with max coverage, prefer the one adjacent to the target
            top_edges = [e for e, c in coverage.items() if c == max_coverage]
            adjacent_top = [e for e in top_edges if e in target_adjacent]
            best_key = adjacent_top[0] if adjacent_top else top_edges[0]
        else:
            best_key = max(coverage, key=lambda e: coverage[e])
        meta     = edge_meta_map[best_key]
        src, dst = best_key

        cut_entry = {
            "from":             src,
            "to":               dst,
            "relationship":     meta.get("edge_type", "CAN_ASSUME"),
            "paths_eliminated": coverage[best_key],
        }

        if meta.get("edge_type") == "CAN_ESCALATE":
            method_id = meta.get("method_id")
            method    = get_method(method_id) if method_id else {}
            cut_entry["method_id"]   = method_id
            cut_entry["method_name"] = meta.get("method_name") or method.get("name", "Unknown method")
            cut_entry["permissions"] = meta.get("permissions") or method.get("permissions", [])
            cut_entry["severity"]    = meta.get("severity") or method.get("severity", "UNKNOWN")
            cut_entry["aws_fix"]     = method.get("aws_fix", f"Revoke {cut_entry['permissions']} from role {src}")
        else:
            cut_entry["aws_fix"] = _can_assume_fix(src, dst)

        cut_edges.append(cut_entry)

        remaining_paths = [
            p for p in remaining_paths if best_key not in p["edge_keys"]
        ]

    return cut_edges, remaining_paths


def get_minimum_cut(target: str = "AdminRole", scenario_name: str = None):
    """
    Find the minimum set of edges to remove to eliminate all attack paths.

    Targeted Remediation — Two-Phase Choke Point Algorithm:

    Phase 1 (Surgical): Run greedy set cover using ONLY CAN_ESCALATE edges.
      These are permission-level fixes — revoke a dangerous IAM action without
      touching any legitimate role assumption chain.

    Phase 2 (Fallback): For paths that cannot be covered by any escalation edge,
      fall back to CAN_ASSUME edges — these require updating role trust policies.

    This ensures the output always recommends the least-destructive fix first:
    revoke the dangerous permission before recommending breaking the role chain.
    """

    params = {"target": target}
    if scenario_name:
        params["scenario_name"] = scenario_name
        target_filter = "{name: $target, scenario: $scenario_name}"
    else:
        target_filter = "{name: $target}"

    query = f"""
    MATCH path = (u:User)-[:CAN_ASSUME|CAN_ESCALATE*1..{MAX_DEPTH}]->(r:Role {target_filter})
    RETURN
        [node in nodes(path) | node.name] AS path_nodes,
        [rel  in relationships(path) | {{
            edge_type:   type(rel),
            method_id:   rel.method_id,
            method_name: rel.method_name,
            permissions: rel.permissions,
            severity:    rel.severity
        }}] AS path_rels
    """

    results = neo4j_db.run_query(query, params)

    if not results:
        return {
            "target":             target,
            "total_attack_paths": 0,
            "escalation_cuts":    [],
            "assume_cuts":        [],
            "minimum_cut":        [],
            "cut_size":           0,
            "explanation":        f"No attack paths found to {target}. Nothing to cut.",
        }

    # Build path objects
    all_paths = []
    for row in results:
        nodes = row["path_nodes"]
        rels  = row["path_rels"]
        edges = []
        for i, rel in enumerate(rels):
            edge_key = (nodes[i], nodes[i + 1])
            edges.append((edge_key, rel))
        all_paths.append({
            "path_str":  " → ".join(nodes),
            "edges":     edges,
            "edge_keys": [e[0] for e in edges],
        })

    total_paths = len(all_paths)

    # ── Phase 1: Surgical — cut using CAN_ESCALATE edges only ────────────────
    # prefer_target_adjacent=True: when two CAN_ESCALATE edges cover equal paths,
    # prefer the one immediately before AdminRole — most surgical, least disruption.
    escalation_cuts, uncovered_paths = _greedy_cut(
        all_paths.copy(), edge_type_filter="CAN_ESCALATE",
        prefer_target_adjacent=True
    )

    # ── Phase 2: Fallback — cut remaining paths using CAN_ASSUME edges ───────
    # prefer_target_adjacent=True ensures we cut the edge closest to AdminRole,
    # not an early edge that breaks legitimate business role chains.
    assume_cuts, _ = _greedy_cut(uncovered_paths, edge_type_filter=None,
                                  prefer_target_adjacent=True)

    # Combined cut list (escalation cuts first)
    minimum_cut = escalation_cuts + assume_cuts
    cut_size    = len(minimum_cut)

    # Build explanation
    if not uncovered_paths:
        strategy = (
            f"All {total_paths} attack path(s) can be eliminated by revoking "
            f"{len(escalation_cuts)} dangerous IAM permission(s) — "
            f"no trust policy changes needed."
        )
    elif escalation_cuts:
        strategy = (
            f"{len(escalation_cuts)} path(s) fixed by revoking escalation permissions; "
            f"{len(assume_cuts)} path(s) require trust policy changes (no escalation edge available)."
        )
    else:
        strategy = (
            f"No CAN_ESCALATE edges found in attack paths. "
            f"All {total_paths} path(s) require trust policy changes."
        )

    explanation = (
        f"Removing {cut_size} edge(s) eliminates all {total_paths} "
        f"attack path(s) to {target}. {strategy}"
    )

    return {
        "target":             target,
        "total_attack_paths": total_paths,
        "escalation_cuts":    escalation_cuts,    # phase 1 — revoke dangerous permissions
        "assume_cuts":        assume_cuts,         # phase 2 — update trust policies
        "minimum_cut":        minimum_cut,         # combined, escalation cuts first
        "cut_size":           cut_size,
        "explanation":        explanation,
    }
