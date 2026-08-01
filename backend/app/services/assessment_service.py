"""
Security assessment: findings, posture, and history.

One place that answers "how secure is this environment?", so the dashboard, the
findings view, the compliance view, and the report generator all agree — they
read the same assessment rather than each recomputing part of it.

Snapshots make posture comparable over time, which turns a one-off scan into a
programme: a team can show that last month's remediation actually moved the
number, and CI can fail a build that regresses it.
"""

import logging
from datetime import UTC, datetime
from typing import Any

from pymongo import DESCENDING
from pymongo.errors import PyMongoError

from app.analysis.posture import calculate_posture
from app.core.cache import cache_get, cache_set
from app.db.mongo import get_database
from app.findings.engine import compliance_report, evaluate, summarise, top_risks
from app.graph.model import AttackGraph
from app.graph.repository import load_scenario_metadata

logger = logging.getLogger("darkstate.services.assessment")

MAX_SNAPSHOTS_RETURNED = 60


def assess(graph: AttackGraph, scenario: str | None) -> dict:
    """
    Full assessment of a scenario: findings, posture, compliance.

    Cached, because it is the most expensive call in the product — every rule
    runs, and each affected entity gets a reachability and blast radius
    computation. Collection and scenario edits invalidate the scenario's cache.
    """
    cached = cache_get("assessment", scenario)
    if cached is not None:
        return cached

    metadata = load_scenario_metadata(scenario)
    findings = evaluate(graph, metadata)
    stats = graph.stats()

    result = {
        "scenario_name": scenario,
        "generated_at": datetime.now(UTC).isoformat(),
        "posture": calculate_posture(findings, stats),
        "summary": summarise(findings),
        "top_risks": top_risks(findings, limit=5),
        "findings": [finding.to_dict() for finding in findings],
        "compliance": compliance_report(findings),
        "collection_metadata": {
            "collected_at": metadata.get("collected_at"),
            "unavailable": metadata.get("unavailable", []),
        },
    }

    cache_set(result, "assessment", scenario)
    return result


def filter_findings(
    findings: list[dict],
    severity: str | None = None,
    category: str | None = None,
    entity: str | None = None,
    framework: str | None = None,
    search: str | None = None,
) -> list[dict]:
    """Apply the findings-view filters server-side."""
    results = findings

    if severity:
        wanted = {value.strip().upper() for value in severity.split(",")}
        results = [finding for finding in results if finding["severity"] in wanted]

    if category:
        results = [finding for finding in results if finding["category"] == category]

    if entity:
        needle = entity.lower()
        results = [finding for finding in results if needle in finding["entity"].lower()]

    if framework:
        results = [
            finding
            for finding in results
            if any(control["framework"] == framework for control in finding["compliance"])
        ]

    if search:
        needle = search.lower()
        results = [
            finding
            for finding in results
            if needle in finding["title"].lower()
            or needle in finding["summary"].lower()
            or needle in finding["entity"].lower()
            or needle in finding["rule_id"].lower()
        ]

    return results


# ── Snapshots ─────────────────────────────────────────────────────────────────

def _snapshots():
    return get_database().posture_snapshots


def save_snapshot(tenant_id: str, scenario: str, assessment: dict, label: str = "") -> dict:
    """
    Persist a point-in-time posture record.

    Only the summary is stored, not every finding — a snapshot exists to show a
    trend, and keeping full findings for every scan would grow without bound.
    """
    posture = assessment["posture"]
    summary = assessment["summary"]

    snapshot = {
        "tenant_id": tenant_id,
        "scenario_name": scenario,
        "label": label.strip(),
        "captured_at": datetime.now(UTC).isoformat(),
        "score": posture["score"],
        "grade": posture["grade"],
        "total_findings": summary["total"],
        "by_severity": summary["by_severity"],
        "categories": posture["categories"],
        "graph": posture.get("graph", {}),
        "compliance_rates": {
            framework["framework"]: framework["compliance_rate"]
            for framework in assessment["compliance"]["frameworks"]
        },
    }

    try:
        result = _snapshots().insert_one(dict(snapshot))
        snapshot["id"] = str(result.inserted_id)
    except PyMongoError as exc:
        logger.warning("Could not persist posture snapshot: %s", exc)
        snapshot["id"] = None

    snapshot.pop("_id", None)
    return snapshot


def list_snapshots(tenant_id: str, scenario: str | None = None, limit: int = 30) -> list[dict]:
    """Snapshot history, newest first."""
    query: dict[str, Any] = {"tenant_id": tenant_id}
    if scenario:
        query["scenario_name"] = scenario

    try:
        cursor = (
            _snapshots()
            .find(query, {"_id": 0})
            .sort("captured_at", DESCENDING)
            .limit(min(limit, MAX_SNAPSHOTS_RETURNED))
        )
        return list(cursor)
    except PyMongoError as exc:
        logger.warning("Could not read posture snapshots: %s", exc)
        return []


def posture_trend(tenant_id: str, scenario: str | None = None, limit: int = 30) -> dict:
    """
    Posture over time, oldest first, with the change since the previous scan.

    Returned in chart order so the frontend does not have to reverse it.
    """
    snapshots = list_snapshots(tenant_id, scenario, limit)
    series = list(reversed(snapshots))

    if not series:
        return {"points": [], "change": None, "direction": "unknown", "message": "No history yet."}

    points = [
        {
            "captured_at": snapshot["captured_at"],
            "score": snapshot["score"],
            "grade": snapshot["grade"],
            "total_findings": snapshot["total_findings"],
            "critical": snapshot["by_severity"].get("CRITICAL", 0),
            "high": snapshot["by_severity"].get("HIGH", 0),
            "label": snapshot.get("label", ""),
        }
        for snapshot in series
    ]

    if len(points) < 2:
        return {
            "points": points,
            "change": None,
            "direction": "baseline",
            "message": "First snapshot captured — take another after remediating to see the trend.",
        }

    change = points[-1]["score"] - points[-2]["score"]
    direction = "improved" if change > 0 else "regressed" if change < 0 else "unchanged"

    if change > 0:
        message = f"Posture improved by {change} points since the previous scan."
    elif change < 0:
        message = f"Posture regressed by {abs(change)} points since the previous scan."
    else:
        message = "Posture is unchanged since the previous scan."

    return {"points": points, "change": change, "direction": direction, "message": message}


def compare_snapshots(tenant_id: str, scenario: str | None = None) -> dict:
    """Difference between the two most recent snapshots, per severity."""
    snapshots = list_snapshots(tenant_id, scenario, limit=2)

    if len(snapshots) < 2:
        return {"available": False, "message": "At least two snapshots are needed to compare."}

    current, previous = snapshots[0], snapshots[1]

    severity_delta = {
        level: current["by_severity"].get(level, 0) - previous["by_severity"].get(level, 0)
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    return {
        "available": True,
        "current": {"captured_at": current["captured_at"], "score": current["score"], "grade": current["grade"]},
        "previous": {"captured_at": previous["captured_at"], "score": previous["score"], "grade": previous["grade"]},
        "score_change": current["score"] - previous["score"],
        "finding_change": current["total_findings"] - previous["total_findings"],
        "severity_change": severity_delta,
    }
