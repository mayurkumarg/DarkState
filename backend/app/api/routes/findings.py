"""Security findings, compliance, posture, and reporting endpoints."""

from typing import Annotated, Literal

from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

from app.api.deps import CurrentUser, Graph, ScenarioName
from app.core.errors import NotFoundError
from app.findings.compliance import frameworks as compliance_frameworks
from app.findings.model import Category, Severity
from app.findings.rules import REGISTRY
from app.services import assessment_service, report_service

router = APIRouter(tags=["security"])


# ── Findings ──────────────────────────────────────────────────────────────────

@router.get("/findings", summary="Security findings for a scenario")
def list_findings(
    graph: Graph,
    scenario_name: ScenarioName,
    severity: Annotated[str | None, Query(description="Comma-separated, e.g. CRITICAL,HIGH")] = None,
    category: Annotated[str | None, Query()] = None,
    entity: Annotated[str | None, Query(description="Filter by affected entity")] = None,
    framework: Annotated[str | None, Query(description="Only findings failing this framework")] = None,
    search: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict:
    """
    Every detected security problem, ordered by remediation priority.

    Priority combines severity with graph exposure, so an issue on an identity
    many people can reach outranks an equally severe one that is isolated.
    """
    assessment = assessment_service.assess(graph, scenario_name)

    filtered = assessment_service.filter_findings(
        assessment["findings"],
        severity=severity,
        category=category,
        entity=entity,
        framework=framework,
        search=search,
    )

    return {
        "scenario_name": scenario_name,
        "findings": filtered[offset : offset + limit],
        "total": len(filtered),
        "unfiltered_total": assessment["summary"]["total"],
        "offset": offset,
        "limit": limit,
        "summary": assessment["summary"],
        "generated_at": assessment["generated_at"],
    }


@router.get("/findings/rules", summary="The detection rule catalogue")
def list_rules() -> dict:
    """Every detection DarkState runs, with what it looks for."""
    return {
        "total": len(REGISTRY),
        "rules": [
            {
                "rule_id": rule_id,
                "description": (REGISTRY[rule_id].__doc__ or "").strip().split("\n")[0],
            }
            for rule_id in sorted(REGISTRY)
        ],
        "severities": [level.value for level in Severity],
        "categories": [category.value for category in Category],
        "frameworks": compliance_frameworks(),
    }


@router.get("/findings/{rule_id}/entities", summary="Entities affected by one rule")
def findings_for_rule(rule_id: str, graph: Graph, scenario_name: ScenarioName) -> dict:
    """Every entity a single detection fired on."""
    assessment = assessment_service.assess(graph, scenario_name)
    matching = [finding for finding in assessment["findings"] if finding["rule_id"] == rule_id]

    if not matching:
        raise NotFoundError(f"No findings for rule '{rule_id}' in this scenario")

    return {
        "rule_id": rule_id,
        "title": matching[0]["title"],
        "severity": matching[0]["severity"],
        "category": matching[0]["category"],
        "affected": matching,
        "count": len(matching),
    }


# ── Posture ───────────────────────────────────────────────────────────────────

@router.get("/posture", summary="Overall security posture")
def posture(graph: Graph, scenario_name: ScenarioName) -> dict:
    """
    The headline score, grade, and category breakdown.

    This is the one number that answers "are we secure?" and, taken across
    snapshots, "are we improving?".
    """
    assessment = assessment_service.assess(graph, scenario_name)
    return {
        "scenario_name": scenario_name,
        "posture": assessment["posture"],
        "summary": assessment["summary"],
        "top_risks": assessment["top_risks"],
        "collection_metadata": assessment["collection_metadata"],
        "generated_at": assessment["generated_at"],
    }


@router.get("/posture/trend", summary="Posture over time")
def trend(
    user: CurrentUser,
    scenario_name: ScenarioName,
    limit: Annotated[int, Query(ge=2, le=60)] = 30,
) -> dict:
    return assessment_service.posture_trend(user["tenant_id"], scenario_name, limit)


@router.get("/posture/comparison", summary="Change since the previous snapshot")
def comparison(user: CurrentUser, scenario_name: ScenarioName) -> dict:
    return assessment_service.compare_snapshots(user["tenant_id"], scenario_name)


# ── Snapshots ─────────────────────────────────────────────────────────────────

@router.post("/snapshots", summary="Capture a posture snapshot")
def create_snapshot(
    user: CurrentUser,
    graph: Graph,
    scenario_name: ScenarioName,
    label: Annotated[str, Query(max_length=120, description="Optional label, e.g. 'after Q3 remediation'")] = "",
) -> dict:
    """
    Record the current posture so it can be compared later.

    Capture one before remediating and one after — the difference is the
    evidence that the work mattered.
    """
    assessment = assessment_service.assess(graph, scenario_name)
    return assessment_service.save_snapshot(user["tenant_id"], scenario_name or "", assessment, label)


@router.get("/snapshots", summary="Snapshot history")
def list_snapshots(
    user: CurrentUser,
    scenario_name: ScenarioName,
    limit: Annotated[int, Query(ge=1, le=60)] = 30,
) -> dict:
    snapshots = assessment_service.list_snapshots(user["tenant_id"], scenario_name, limit)
    return {"snapshots": snapshots, "total": len(snapshots)}


# ── Compliance ────────────────────────────────────────────────────────────────

@router.get("/compliance", summary="Compliance status by framework")
def compliance(graph: Graph, scenario_name: ScenarioName) -> dict:
    """
    Control-by-control status against CIS AWS Foundations and NIST CSF.

    Controls with no failing findings are reported as passing, so this answers
    "am I compliant?" rather than only "what is broken?".
    """
    assessment = assessment_service.assess(graph, scenario_name)
    return {
        "scenario_name": scenario_name,
        **assessment["compliance"],
        "generated_at": assessment["generated_at"],
    }


# ── Reports ───────────────────────────────────────────────────────────────────

@router.get("/reports/{report_format}", summary="Export an assessment report")
def export_report(
    report_format: Literal["html", "json", "csv"],
    graph: Graph,
    scenario_name: ScenarioName,
    organisation: Annotated[str, Query(max_length=120)] = "",
):
    """
    Export the assessment.

    `html` is a self-contained executive report styled for print — open it and
    print to PDF. `csv` is one row per finding for ticketing. `json` is the full
    assessment for pipelines.
    """
    assessment = assessment_service.assess(graph, scenario_name)
    stem = f"darkstate-{scenario_name or 'all'}"

    if report_format == "html":
        return HTMLResponse(
            report_service.to_html(assessment, organisation),
            headers={"Content-Disposition": f'inline; filename="{stem}-report.html"'},
        )

    if report_format == "csv":
        return PlainTextResponse(
            report_service.to_csv(assessment),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{stem}-findings.csv"'},
        )

    return PlainTextResponse(
        report_service.to_json(assessment),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{stem}-assessment.json"'},
    )
