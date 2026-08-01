"""
DarkState — Synthetic Scaling Benchmark
========================================
Measures performance across graph sizes: 100 / 1000 / 10000 / 50000 nodes.

For each size, it:
  1. Generates a synthetic IAM graph (users, roles, escalation chains)
  2. Ingests it into Neo4j via the DarkState API
  3. Times: ingestion, attack path discovery, blast radius, min-cut

Usage:
    python scripts/synthetic_benchmark.py

Requires: backend running at http://localhost:8000, Neo4j running.
"""

import time
import random
import string
import requests
import json
import statistics

API = "http://localhost:8000"
SIZES = [100, 1000, 10000]          # nodes per benchmark run (50000 optional — slow)
ESCALATION_METHODS = [1, 2, 3, 4, 8, 9, 12, 15, 19, 21, 24, 27]
REPEAT = 3                           # repeat each measurement for stable average


def random_name(prefix: str, idx: int) -> str:
    return f"{prefix}_{idx:05d}"


def generate_scenario(n_nodes: int, scenario_name: str) -> dict:
    """
    Generate a synthetic IAM graph with n_nodes total.
    Ratio: 10% users, 70% roles, 20% resources.
    Creates a linear escalation spine + random lateral edges.
    """
    n_users     = max(1, n_nodes // 10)
    n_resources = max(1, n_nodes // 5)
    n_roles     = n_nodes - n_users - n_resources

    users     = [random_name("User", i)     for i in range(n_users)]
    roles     = [random_name("Role", i)     for i in range(n_roles)]
    resources = [random_name("Resource", i) for i in range(n_resources)]

    nodes = []
    for u in users:
        nodes.append({"type": "User", "name": u})
    for r in roles:
        nodes.append({"type": "Role", "name": r})
    for res in resources:
        nodes.append({"type": "Resource", "name": res, "resource_type": "S3Bucket"})

    relationships = []

    # Each user assumes the first role in a chain
    for i, u in enumerate(users):
        start_role = roles[i % len(roles)]
        relationships.append({"from": u, "to": start_role})

    # Linear escalation spine through roles
    admin_role = roles[-1]
    spine_length = min(len(roles) - 1, 20)
    for i in range(spine_length):
        method_id = random.choice(ESCALATION_METHODS)
        relationships.append({
            "from": roles[i],
            "to": roles[i + 1],
            "type": "CAN_ESCALATE",
            "method_id": method_id,
        })

    # Random CAN_ASSUME lateral edges (10% of role count, max 500)
    n_lateral = min(n_roles // 10, 500)
    for _ in range(n_lateral):
        src = random.choice(roles[:-1])
        dst = random.choice(roles[1:])
        if src != dst:
            relationships.append({"from": src, "to": dst})

    # Admin role accesses some resources
    for res in resources[:min(5, len(resources))]:
        relationships.append({
            "from": admin_role,
            "to": res,
            "type": "HAS_ACCESS",
        })

    return {
        "scenario_name": scenario_name,
        "nodes": nodes,
        "relationships": relationships,
        "_meta": {
            "n_users": n_users,
            "n_roles": n_roles,
            "n_resources": n_resources,
            "n_relationships": len(relationships),
            "admin_role": admin_role,
            "sample_user": users[0],
        }
    }


def timed(fn, *args, **kwargs):
    """Run fn(*args, **kwargs) and return (result, elapsed_ms)."""
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = (time.perf_counter() - t0) * 1000
    return result, elapsed


def run_benchmark(n_nodes: int) -> dict:
    scenario_name = f"bench_{n_nodes}"

    # Delete previous run if exists
    try:
        requests.delete(f"{API}/scenario/{scenario_name}", timeout=30)
    except Exception:
        pass

    payload = generate_scenario(n_nodes, scenario_name)
    meta    = payload.pop("_meta")

    print(f"\n  [{n_nodes} nodes] {meta['n_users']} users, {meta['n_roles']} roles, "
          f"{meta['n_resources']} resources, {meta['n_relationships']} edges")

    # ── Ingestion ─────────────────────────────────────────────────────────────
    ingestion_times = []
    for _ in range(REPEAT):
        try:
            requests.delete(f"{API}/scenario/{scenario_name}", timeout=30)
        except Exception:
            pass
        _, ms = timed(
            requests.post,
            f"{API}/scenario/build",
            json=payload,
            timeout=120,
        )
        ingestion_times.append(ms)
    ingestion_avg = statistics.mean(ingestion_times)

    # ── Attack Path Discovery ─────────────────────────────────────────────────
    sample_user = meta["sample_user"]
    attack_times = []
    for _ in range(REPEAT):
        _, ms = timed(
            requests.get,
            f"{API}/attack-path/{sample_user}",
            params={"scenario_name": scenario_name},
            timeout=120,
        )
        attack_times.append(ms)
    attack_avg = statistics.mean(attack_times)

    # ── Blast Radius ──────────────────────────────────────────────────────────
    blast_times = []
    for _ in range(REPEAT):
        _, ms = timed(
            requests.get,
            f"{API}/blast-radius/{sample_user}",
            params={"scenario_name": scenario_name},
            timeout=120,
        )
        blast_times.append(ms)
    blast_avg = statistics.mean(blast_times)

    # ── Min Cut ───────────────────────────────────────────────────────────────
    admin_role = meta["admin_role"]
    mincut_times = []
    for _ in range(REPEAT):
        _, ms = timed(
            requests.get,
            f"{API}/minimum-cut",
            params={"target": admin_role, "scenario_name": scenario_name},
            timeout=120,
        )
        mincut_times.append(ms)
    mincut_avg = statistics.mean(mincut_times)

    return {
        "n_nodes":          n_nodes,
        "n_edges":          meta["n_relationships"],
        "ingestion_ms":     round(ingestion_avg, 1),
        "attack_path_ms":   round(attack_avg, 1),
        "blast_radius_ms":  round(blast_avg, 1),
        "min_cut_ms":       round(mincut_avg, 1),
    }


def main():
    print("=" * 65)
    print("  DarkState Synthetic Scaling Benchmark")
    print("=" * 65)

    # Verify backend is reachable
    try:
        r = requests.get(f"{API}/", timeout=5)
        r.raise_for_status()
    except Exception as e:
        print(f"\n  ERROR: Cannot reach backend at {API}")
        print(f"  Start it first: cd backend && uvicorn app.main:app --reload")
        return

    results = []
    for n in SIZES:
        print(f"\n  Benchmarking {n} nodes (each measurement averaged over {REPEAT} runs)...")
        try:
            r = run_benchmark(n)
            results.append(r)
            print(f"    Ingestion       : {r['ingestion_ms']:>8.1f} ms")
            print(f"    Attack Paths    : {r['attack_path_ms']:>8.1f} ms")
            print(f"    Blast Radius    : {r['blast_radius_ms']:>8.1f} ms")
            print(f"    Min Cut         : {r['min_cut_ms']:>8.1f} ms")
        except Exception as e:
            print(f"    FAILED: {e}")

    print("\n\n" + "=" * 65)
    print("  RESULTS TABLE")
    print("=" * 65)
    print(f"  {'Nodes':>8}  {'Edges':>8}  {'Ingest':>10}  {'Attack':>10}  {'Blast':>10}  {'MinCut':>10}")
    print(f"  {'-'*8}  {'-'*8}  {'-'*10}  {'-'*10}  {'-'*10}  {'-'*10}")
    for r in results:
        print(
            f"  {r['n_nodes']:>8,}  {r['n_edges']:>8,}  "
            f"{r['ingestion_ms']:>9.0f}ms  "
            f"{r['attack_path_ms']:>9.0f}ms  "
            f"{r['blast_radius_ms']:>9.0f}ms  "
            f"{r['min_cut_ms']:>9.0f}ms"
        )
    print("=" * 65)

    # Save results JSON
    out_path = "benchmark_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n  Results saved to {out_path}")


if __name__ == "__main__":
    main()
