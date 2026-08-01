"""
Cross-entity search.

Backs the command palette. One query returns identities, resources, findings,
and scenarios together, so a user who knows only a role name can jump straight
to it without deciding which page to look on first.
"""

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import Graph, ScenarioName
from app.graph.model import NodeType, is_high_privilege
from app.graph.repository import list_scenarios
from app.services import assessment_service

router = APIRouter(tags=["search"])

MAX_PER_GROUP = 8


@router.get("/search", summary="Search identities, resources, findings, and scenarios")
def search(
    graph: Graph,
    scenario_name: ScenarioName,
    q: Annotated[str, Query(min_length=1, max_length=120, description="Search term")],
    include_findings: Annotated[bool, Query()] = True,
) -> dict:
    """
    Match a term across every entity type.

    Results are ranked so exact and prefix matches surface above substring
    matches — typing "Admin" should offer AdminRole before SuperAdminRoleV2.
    """
    needle = q.strip().lower()
    if not needle:
        return _empty(q)

    identities, resources = [], []

    for name, node in graph.nodes.items():
        if needle not in name.lower():
            continue

        entry = {
            "id": name,
            "label": name,
            "type": node.type,
            "score": _rank(name.lower(), needle),
        }

        if node.type == NodeType.RESOURCE:
            entry["resource_type"] = node.resource_type or "Resource"
            entry["accessible_by"] = sum(
                1 for principal, targets in graph.access.items() if name in targets
            )
            resources.append(entry)
        else:
            entry["privileged"] = is_high_privilege(name)
            entry["can_reach"] = len(graph.outgoing(name))
            entry["reachable_by"] = len(graph.incoming(name))
            identities.append(entry)

    findings: list[dict] = []
    if include_findings:
        assessment = assessment_service.assess(graph, scenario_name)
        for finding in assessment["findings"]:
            haystack = f"{finding['title']} {finding['entity']} {finding['rule_id']}".lower()
            if needle in haystack:
                findings.append(
                    {
                        "id": f"{finding['rule_id']}:{finding['entity']}",
                        "label": finding["title"],
                        "entity": finding["entity"],
                        "severity": finding["severity"],
                        "rule_id": finding["rule_id"],
                        "priority_band": finding["priority_band"],
                        "score": _rank(finding["entity"].lower(), needle),
                    }
                )

    scenarios = [
        {"id": entry["name"], "label": entry["name"], "nodes": entry["nodes"]}
        for entry in _safe_scenarios()
        if needle in entry["name"].lower()
    ]

    identities.sort(key=lambda entry: (-entry["score"], entry["label"]))
    resources.sort(key=lambda entry: (-entry["score"], entry["label"]))
    findings.sort(key=lambda entry: (-entry["score"], entry["label"]))

    groups = {
        "identities": identities[:MAX_PER_GROUP],
        "resources": resources[:MAX_PER_GROUP],
        "findings": findings[:MAX_PER_GROUP],
        "scenarios": scenarios[:MAX_PER_GROUP],
    }

    return {
        "query": q,
        "results": groups,
        "total": sum(len(group) for group in groups.values()),
        "truncated": {
            "identities": max(0, len(identities) - MAX_PER_GROUP),
            "resources": max(0, len(resources) - MAX_PER_GROUP),
            "findings": max(0, len(findings) - MAX_PER_GROUP),
        },
    }


def _rank(candidate: str, needle: str) -> int:
    """Exact match beats prefix, prefix beats substring."""
    if candidate == needle:
        return 3
    if candidate.startswith(needle):
        return 2
    return 1


def _safe_scenarios() -> list[dict]:
    """Scenario list, tolerating an unavailable graph database."""
    try:
        return list_scenarios()
    except Exception:
        return []


def _empty(query: str) -> dict:
    return {
        "query": query,
        "results": {"identities": [], "resources": [], "findings": [], "scenarios": []},
        "total": 0,
        "truncated": {"identities": 0, "resources": 0, "findings": 0},
    }
