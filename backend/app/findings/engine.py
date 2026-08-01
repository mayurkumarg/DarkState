"""
The findings engine.

Runs every registered rule against a scenario, then enriches each finding with
graph context — how reachable the affected entity is, and what its compromise
would cost.

That enrichment is the point. A flat configuration scanner reports "this role
has a wildcard policy" identically whether the role is unreachable or every
developer can assume it. Those are not the same problem, and presenting them
the same way is why security teams drown in findings they cannot triage.
DarkState knows the difference because it has the graph.
"""

import logging
from collections import Counter, defaultdict

from app.analysis.blast_radius import get_blast_radius
from app.findings import compliance
from app.findings.model import Category, Finding, Severity
from app.findings.rules import all_rules
from app.graph.model import AttackGraph, is_high_privilege

logger = logging.getLogger("darkstate.findings")


def evaluate(graph: AttackGraph, metadata: dict | None = None) -> list[Finding]:
    """Run every rule and return findings ordered by remediation priority."""
    metadata = metadata or {}
    findings: list[Finding] = []

    for rule in all_rules():
        try:
            findings.extend(rule(graph, metadata))
        except Exception:
            # One malformed rule must not take down the whole assessment.
            logger.exception("Rule %s failed", getattr(rule, "rule_id", rule.__name__))

    _enrich_with_graph_context(graph, findings)
    findings.sort(key=lambda finding: (-finding.priority, -finding.severity.rank, finding.entity))

    logger.info("Evaluated %d rules, produced %d findings", len(all_rules()), len(findings))
    return findings


def _enrich_with_graph_context(graph: AttackGraph, findings: list[Finding]) -> None:
    """
    Attach reachability and blast radius to each finding.

    Both are computed once per distinct entity rather than per finding — an
    entity commonly carries several findings, and blast radius is the expensive
    part.
    """
    entities = {finding.entity for finding in findings if graph.has_node(finding.entity)}
    if not entities:
        return

    privileged = [role for role in graph.roles if is_high_privilege(role)]

    reach_count: dict[str, int] = {}
    blast: dict[str, int] = {}
    on_path: dict[str, bool] = {}

    for entity in entities:
        reach_count[entity] = sum(
            1 for user in graph.users if user == entity or graph.can_reach(user, entity)
        )
        blast[entity] = get_blast_radius(graph, entity)["blast_radius_score"]
        on_path[entity] = any(
            entity == target or graph.can_reach(entity, target) for target in privileged
        )

    for finding in findings:
        finding.reachable_by = reach_count.get(finding.entity, 0)
        finding.blast_radius = blast.get(finding.entity, 0)
        finding.on_attack_path = on_path.get(finding.entity, False)


# ── Aggregation ───────────────────────────────────────────────────────────────

def summarise(findings: list[Finding]) -> dict:
    """Counts and rollups for the dashboard."""
    by_severity = Counter(finding.severity.value for finding in findings)
    by_category = Counter(finding.category.value for finding in findings)
    by_band = Counter(finding.priority_band for finding in findings)

    return {
        "total": len(findings),
        "by_severity": {
            level.value: by_severity.get(level.value, 0)
            for level in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
        },
        "by_category": {
            category.value: by_category.get(category.value, 0) for category in Category
        },
        "by_priority_band": {band: by_band.get(band, 0) for band in ("P1", "P2", "P3", "P4")},
        "affected_entities": len({finding.entity for finding in findings}),
    }


def assessable_controls() -> set[str]:
    """
    Controls that at least one detection rule can actually test.

    Anything outside this set is reported as "not assessed" rather than
    "passing". Reporting an untested control as a pass would overstate
    compliance — the most damaging thing a compliance view can do, because it
    tells a team they are covered where nothing has been checked.
    """
    covered: set[str] = set()
    for rule in all_rules():
        covered.update(getattr(rule, "control_ids", ()))
    return covered


def compliance_report(findings: list[Finding]) -> dict:
    """
    Control-by-control status for each framework.

    Three states, not two:
      fail          a rule tested this control and found violations
      pass          a rule tested this control and found none
      not_assessed  no rule covers this control yet

    The compliance rate is computed over assessed controls only, and the
    coverage figure is reported alongside it so the number is never read
    without knowing how much of the framework it represents.
    """
    failing: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        for control_id in finding.control_ids:
            failing[control_id].append(finding)

    # A control is testable if any rule declares it, or if a finding cited it.
    testable = assessable_controls() | set(failing)

    by_framework: dict[str, list[dict]] = defaultdict(list)

    for control_id, control in compliance.CONTROLS.items():
        related = failing.get(control_id, [])
        worst = max((f.severity for f in related), key=lambda s: s.rank, default=None)

        if related:
            status = "fail"
        elif control_id in testable:
            status = "pass"
        else:
            status = "not_assessed"

        by_framework[control.framework].append(
            {
                "id": control_id,
                "control": control.id,
                "title": control.title,
                "description": control.description,
                "status": status,
                "finding_count": len(related),
                "worst_severity": worst.value if worst else None,
                "affected_entities": sorted({finding.entity for finding in related})[:10],
            }
        )

    frameworks = []
    for framework, controls in by_framework.items():
        controls.sort(key=lambda entry: _control_sort_key(entry["control"]))

        failed = sum(1 for entry in controls if entry["status"] == "fail")
        passed = sum(1 for entry in controls if entry["status"] == "pass")
        not_assessed = sum(1 for entry in controls if entry["status"] == "not_assessed")
        assessed = failed + passed

        frameworks.append(
            {
                "framework": framework,
                "controls": controls,
                "total_controls": len(controls),
                "assessed_controls": assessed,
                "failed_controls": failed,
                "passed_controls": passed,
                "not_assessed_controls": not_assessed,
                # Over assessed controls only — see the docstring.
                "compliance_rate": round((passed / assessed) * 100) if assessed else 0,
                "coverage_rate": round((assessed / len(controls)) * 100) if controls else 0,
            }
        )

    frameworks.sort(key=lambda entry: entry["framework"])
    return {"frameworks": frameworks}


def _control_sort_key(control: str):
    """Sort 1.10 after 1.9, not before it."""
    parts = control.replace("-", ".").split(".")
    return tuple(int(part) if part.isdigit() else part for part in parts)


def top_risks(findings: list[Finding], limit: int = 5) -> list[dict]:
    """The findings a team should work first."""
    return [finding.to_dict() for finding in findings[:limit]]
