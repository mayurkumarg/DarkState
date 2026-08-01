"""
Research benchmark helper for DarkState.

This script measures only what is available in the current environment:
1. Live HTTP endpoint latency for a running backend.
2. Offline graph statistics from a scenario JSON file.

It does not fabricate graph-analysis timings when Neo4j is unavailable. Analysis
endpoints are called and their HTTP status/body are recorded verbatim.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _request(base_url: str, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> dict:
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=payload,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            text = response.read().decode("utf-8", errors="replace")
            return {
                "status": response.status,
                "latency_ms": (time.perf_counter() - start) * 1000,
                "body": text[:500],
            }
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", errors="replace")
        return {
            "status": exc.code,
            "latency_ms": (time.perf_counter() - start) * 1000,
            "body": text[:500],
        }
    except Exception as exc:
        return {
            "status": "error",
            "latency_ms": (time.perf_counter() - start) * 1000,
            "error": str(exc),
        }


def _summarize_latencies(samples: list[dict]) -> dict:
    latencies = [sample["latency_ms"] for sample in samples if isinstance(sample.get("latency_ms"), (int, float))]
    if not latencies:
        return {"samples": samples}
    return {
        "count": len(latencies),
        "min_ms": min(latencies),
        "mean_ms": statistics.mean(latencies),
        "median_ms": statistics.median(latencies),
        "max_ms": max(latencies),
        "samples": samples,
    }


def _scenario_stats(path: Path) -> dict:
    if not path.is_absolute():
        cwd_path = Path.cwd() / path
        root_path = PROJECT_ROOT / path
        path = cwd_path if cwd_path.exists() else root_path

    if not path.exists():
        raise FileNotFoundError(
            f"Scenario file not found: {path}. "
            "Pass --scenario-file with an absolute path or run from the project root."
        )

    data = json.loads(path.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    relationships = data.get("relationships", [])
    node_types = Counter(node.get("type", "UNKNOWN") for node in nodes)
    edge_types = Counter(rel.get("type", "CAN_ASSUME") for rel in relationships)
    n = len(nodes)
    e = len(relationships)
    return {
        "scenario_name": data.get("scenario_name"),
        "node_count": n,
        "edge_count": e,
        "node_types": dict(node_types),
        "edge_types": dict(edge_types),
        "directed_density": e / (n * (n - 1)) if n > 1 else 0,
    }


def run(base_url: str, scenario_file: Path, iterations: int) -> dict:
    health_samples = [_request(base_url, "GET", "/health") for _ in range(iterations)]

    email = f"research_bench_{uuid.uuid4().hex[:8]}@darkstate.local"
    password = "ResearchBench123!"
    signup = _request(base_url, "POST", "/auth/signup", {"email": email, "password": password, "name": "Research Benchmark"})
    login = _request(base_url, "POST", "/auth/login", {"email": email, "password": password})

    me = {"status": "skipped", "reason": "login did not return a token"}
    try:
        token = json.loads(login.get("body", "{}")).get("token")
        if token:
            me = _request(base_url, "GET", "/auth/me", headers={"Authorization": f"Bearer {token}"})
    except Exception as exc:
        me = {"status": "error", "error": str(exc)}

    analysis_probe = _request(
        base_url,
        "GET",
        "/api/analysis/attack-path/DevUser?scenario_name=EnterpriseAttack&target_node=AdminRole",
    )

    return {
        "http": {
            "health": _summarize_latencies(health_samples),
            "signup": signup,
            "login": login,
            "me": me,
            "analysis_probe": analysis_probe,
        },
        "scenario_file": _scenario_stats(scenario_file),
        "notes": [
            "Delete the benchmark user from MongoDB after runs if persistent accounts matter.",
            "Analysis endpoint latency is meaningful only when Neo4j is reachable and the scenario is loaded.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--scenario-file", default="enterprise_scenario.json")
    parser.add_argument("--iterations", type=int, default=10)
    args = parser.parse_args()

    result = run(args.base_url, Path(args.scenario_file), args.iterations)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
