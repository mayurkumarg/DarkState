"""
Shared test fixtures.

Because analyses operate on an in-memory AttackGraph rather than querying Neo4j
directly, the whole reasoning layer is testable with no database running. Only
the API tests need stubbing, and those patch the graph loader.
"""

import json
import os
from pathlib import Path

import pytest

# Configure the environment before app modules import their settings.
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("JWT_SECRET", "test-secret-value-for-the-suite-only")
os.environ.setdefault("REDIS_URL", "")
os.environ.setdefault("USE_REAL_AWS", "false")

from app.graph.model import AttackGraph, Edge, EdgeType, Node, NodeType  # noqa: E402
from app.parsers.escalation_registry import get_method  # noqa: E402

DATA_DIR = Path(__file__).resolve().parent.parent / "app" / "data"


def build_graph(nodes: list[dict], relationships: list[dict], scenario: str = "test") -> AttackGraph:
    """Construct an AttackGraph from a scenario definition, as the repository would."""
    graph = AttackGraph(scenario=scenario)

    for node in nodes:
        graph.add_node(
            Node(
                name=node["name"],
                type=node["type"],
                resource_type=node.get("resource_type"),
                permissions=tuple(node.get("permissions") or ()),
            )
        )

    for rel in relationships:
        rel_type = rel.get("type", EdgeType.CAN_ASSUME)
        if rel.get("method_id") and rel_type != EdgeType.HAS_ACCESS:
            rel_type = EdgeType.CAN_ESCALATE

        if rel_type == EdgeType.CAN_ESCALATE:
            meta = get_method(rel.get("method_id")) or {}
            edge = Edge(
                source=rel["from"],
                target=rel["to"],
                type=EdgeType.CAN_ESCALATE,
                effort=meta.get("effort_score", 3),
                method_id=rel.get("method_id"),
                method_name=meta.get("name", "Unknown method"),
                permissions=tuple(meta.get("permissions", ())),
                severity=meta.get("severity", "HIGH"),
            )
        else:
            edge = Edge(source=rel["from"], target=rel["to"], type=rel_type, effort=1)

        graph.add_edge(edge)

    return graph


@pytest.fixture
def simple_graph() -> AttackGraph:
    """
    A minimal graph with one clear escalation chain.

        DevUser -> DevRole -> SupportRole -> AdminRole -> secrets-bucket
                                       (escalation, method 1)
    """
    return build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "DevUser"},
            {"type": NodeType.USER, "name": "IsolatedUser"},
            {"type": NodeType.ROLE, "name": "DevRole"},
            {"type": NodeType.ROLE, "name": "SupportRole"},
            {"type": NodeType.ROLE, "name": "AdminRole"},
            {"type": NodeType.RESOURCE, "name": "secrets-bucket", "resource_type": "S3Bucket"},
        ],
        relationships=[
            {"from": "DevUser", "to": "DevRole"},
            {"from": "DevRole", "to": "SupportRole"},
            {"from": "SupportRole", "to": "AdminRole", "type": EdgeType.CAN_ESCALATE, "method_id": 1},
            {"from": "AdminRole", "to": "secrets-bucket", "type": EdgeType.HAS_ACCESS},
        ],
    )


@pytest.fixture
def cyclic_graph() -> AttackGraph:
    """A graph containing a three-role trust cycle reachable from a user."""
    return build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "CycleUser"},
            {"type": NodeType.ROLE, "name": "RoleA"},
            {"type": NodeType.ROLE, "name": "RoleB"},
            {"type": NodeType.ROLE, "name": "RoleC"},
            {"type": NodeType.ROLE, "name": "OutsideRole"},
        ],
        relationships=[
            {"from": "CycleUser", "to": "RoleA"},
            {"from": "RoleA", "to": "RoleB"},
            {"from": "RoleB", "to": "RoleC"},
            {"from": "RoleC", "to": "RoleA"},
            {"from": "RoleC", "to": "OutsideRole"},
        ],
    )


@pytest.fixture(scope="session")
def enterprise_scenario() -> dict:
    """The bundled 100-node sample scenario definition."""
    with (DATA_DIR / "scenarios" / "enterprise_attack.json").open(encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture
def enterprise_graph(enterprise_scenario) -> AttackGraph:
    """The bundled sample scenario as an AttackGraph."""
    return build_graph(
        enterprise_scenario["nodes"],
        enterprise_scenario["relationships"],
        scenario=enterprise_scenario["scenario_name"],
    )
