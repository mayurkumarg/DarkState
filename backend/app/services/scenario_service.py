"""
Scenario lifecycle: build, load samples, delete.

A scenario is a named, isolated subgraph. Everything in it carries the scenario
name, so multiple accounts (or before/after snapshots of one account) coexist
in a single Neo4j instance without interfering.

Sample scenarios live as JSON under app/data/scenarios/ rather than as Python
literals inside a router, so they can be inspected, diffed, and extended
without touching code.
"""

import json
import logging
from functools import lru_cache
from pathlib import Path

from app.core.cache import invalidate_scenario
from app.core.errors import NotFoundError, ValidationError
from app.core.validation import validate_scenario_request
from app.graph.builder import graph_builder
from app.graph.repository import get_scenario_detail, list_scenarios

logger = logging.getLogger("darkstate.services.scenario")

SCENARIO_DIR = Path(__file__).resolve().parent.parent / "data" / "scenarios"


@lru_cache(maxsize=8)
def _load_sample(name: str) -> dict:
    """Read a bundled sample scenario from disk."""
    path = SCENARIO_DIR / f"{name}.json"
    if not path.is_file():
        raise NotFoundError(f"Sample scenario '{name}' does not exist")

    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def available_samples() -> list[dict]:
    """List the sample scenarios bundled with the application."""
    samples = []
    for path in sorted(SCENARIO_DIR.glob("*.json")):
        try:
            with path.open(encoding="utf-8") as handle:
                data = json.load(handle)
            samples.append(
                {
                    "id": path.stem,
                    "scenario_name": data.get("scenario_name", path.stem),
                    "description": data.get("description", ""),
                    "nodes": len(data.get("nodes", [])),
                    "relationships": len(data.get("relationships", [])),
                }
            )
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Skipping unreadable sample scenario %s: %s", path.name, exc)

    return samples


def build_scenario(payload: dict) -> dict:
    """
    Validate and write a scenario into the graph.

    Rebuilding an existing scenario replaces it, so repeated demo loads stay
    idempotent instead of accumulating duplicate relationships.
    """
    data = validate_scenario_request(payload)
    scenario = data["scenario_name"]

    graph_builder.delete_scenario(scenario)
    graph_builder.create_scenario(scenario)

    node_count = graph_builder.upsert_nodes(data["nodes"], scenario)
    edge_counts = graph_builder.create_edges(data["relationships"], scenario)

    invalidate_scenario(scenario)

    logger.info(
        "Built scenario '%s': %d nodes, %d relationships",
        scenario,
        node_count,
        sum(edge_counts.values()),
    )

    return {
        "status": "built",
        "scenario_name": scenario,
        "nodes": node_count,
        **edge_counts,
        "total_relationships": sum(edge_counts.values()),
    }


def load_sample_scenario(name: str = "enterprise_attack") -> dict:
    """Build one of the bundled sample scenarios into the graph."""
    logger.info("Loading sample scenario '%s'", name)
    return build_scenario(_load_sample(name))


def delete_scenario(scenario: str) -> dict:
    """Remove a scenario and everything it contains."""
    result = graph_builder.delete_scenario(scenario)
    invalidate_scenario(scenario)

    if result["deleted_nodes"] == 0:
        raise NotFoundError(f"Scenario '{scenario}' not found")

    return {"status": "deleted", **result}


def get_scenarios() -> list[dict]:
    """List every scenario currently in the graph."""
    return list_scenarios()


def get_scenario(scenario: str) -> dict:
    """Return the full contents of one scenario."""
    return get_scenario_detail(scenario)
