"""Findings engine, graph-aware prioritisation, posture scoring, and compliance."""

import pytest

from app.analysis.posture import calculate_posture
from app.findings.compliance import CONTROLS
from app.findings.engine import (
    assessable_controls,
    compliance_report,
    evaluate,
    summarise,
)
from app.findings.model import Category, Finding, Severity
from app.findings.rules import REGISTRY, all_rules
from app.graph.model import NodeType
from tests.conftest import build_graph


def make_finding(severity=Severity.HIGH, entity="Role", **context) -> Finding:
    finding = Finding(
        rule_id="TEST-001",
        title="test finding",
        severity=severity,
        category=Category.PRIVILEGE_ESCALATION,
        entity=entity,
        entity_type=NodeType.ROLE,
        summary="",
        rationale="",
        remediation="",
    )
    for key, value in context.items():
        setattr(finding, key, value)
    return finding


# ── Rule catalogue ────────────────────────────────────────────────────────────

def test_rules_are_registered():
    assert len(REGISTRY) >= 15


def test_every_rule_declares_valid_controls():
    """A rule citing an unknown control id would silently vanish from the report."""
    for rule in all_rules():
        for control_id in rule.control_ids:
            assert control_id in CONTROLS, f"{rule.rule_id} cites unknown control {control_id}"


def test_rules_tolerate_an_empty_graph():
    """No rule may raise on an environment with nothing in it."""
    empty = build_graph(nodes=[], relationships=[])
    assert evaluate(empty, {}) == []


def test_rules_tolerate_missing_metadata():
    """Metadata-driven rules must no-op when collection could not gather it."""
    graph = build_graph(
        nodes=[{"type": NodeType.USER, "name": "U"}, {"type": NodeType.ROLE, "name": "AdminRole"}],
        relationships=[{"from": "U", "to": "AdminRole"}],
    )
    assert isinstance(evaluate(graph, {}), list)


# ── Detection correctness ─────────────────────────────────────────────────────

def test_detects_escalation_permission(simple_graph):
    findings = evaluate(simple_graph, {})
    escalations = [f for f in findings if f.rule_id == "DS-ESC-001"]

    assert escalations
    assert escalations[0].entity == "SupportRole"
    assert escalations[0].severity is Severity.CRITICAL


def test_detects_wildcard_administrator():
    graph = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {"type": NodeType.ROLE, "name": "GodRole", "permissions": ["*"]},
        ],
        relationships=[{"from": "U", "to": "GodRole"}],
    )
    findings = [f for f in evaluate(graph, {}) if f.rule_id == "DS-PERM-001"]

    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


def test_detects_passrole_escalation_primitive():
    graph = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {
                "type": NodeType.ROLE,
                "name": "BuildRole",
                "permissions": ["iam:PassRole", "ec2:RunInstances"],
            },
        ],
        relationships=[{"from": "U", "to": "BuildRole"}],
    )
    findings = [f for f in evaluate(graph, {}) if f.rule_id == "DS-PERM-003"]

    assert len(findings) == 1
    assert "iam:PassRole" in str(findings[0].evidence) or findings[0].evidence["passrole"]


def test_passrole_without_compute_is_not_flagged():
    """PassRole alone is not an escalation — it needs somewhere to pass the role to."""
    graph = build_graph(
        nodes=[
            {"type": NodeType.USER, "name": "U"},
            {"type": NodeType.ROLE, "name": "R", "permissions": ["iam:PassRole"]},
        ],
        relationships=[{"from": "U", "to": "R"}],
    )
    assert not [f for f in evaluate(graph, {}) if f.rule_id == "DS-PERM-003"]


def test_detects_wildcard_trust_from_metadata():
    graph = build_graph(
        nodes=[{"type": NodeType.ROLE, "name": "OpenRole"}],
        relationships=[],
    )
    findings = [
        f for f in evaluate(graph, {"roles_trusting_wildcard": ["OpenRole"]})
        if f.rule_id == "DS-TRUST-001"
    ]

    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


def test_detects_console_user_without_mfa():
    graph = build_graph(nodes=[{"type": NodeType.USER, "name": "Alice"}], relationships=[])
    findings = [
        f for f in evaluate(graph, {"console_users_without_mfa": ["Alice"]})
        if f.rule_id == "DS-CRED-001"
    ]

    assert len(findings) == 1
    assert "CIS-1.10" in findings[0].control_ids


def test_detects_trust_cycle(cyclic_graph):
    findings = [f for f in evaluate(cyclic_graph, {}) if f.rule_id == "DS-TRUST-003"]

    assert len(findings) == 1
    assert set(findings[0].evidence["members"]) == {"RoleA", "RoleB", "RoleC"}


def test_every_finding_carries_actionable_content(enterprise_graph):
    """A finding without a rationale or remediation is not actionable."""
    for finding in evaluate(enterprise_graph, {}):
        assert finding.summary.strip()
        assert finding.rationale.strip()
        assert finding.remediation.strip()
        assert finding.control_ids


# ── Graph-aware prioritisation ────────────────────────────────────────────────

def test_exposure_rises_with_reachability():
    isolated = make_finding(reachable_by=0, blast_radius=0, on_attack_path=False)
    exposed = make_finding(reachable_by=4, blast_radius=60, on_attack_path=True)

    assert exposed.exposure > isolated.exposure


def test_identical_severity_is_ranked_by_exposure():
    """
    The core differentiator: two equally severe findings are not equally urgent
    if one sits on an identity everybody can reach.
    """
    isolated = make_finding(Severity.CRITICAL, "Lonely", reachable_by=0, blast_radius=5)
    exposed = make_finding(Severity.CRITICAL, "Popular", reachable_by=6, blast_radius=80,
                           on_attack_path=True)

    assert exposed.priority > isolated.priority


def test_severity_still_dominates_exposure():
    """A widely-reachable low finding must not outrank an isolated critical."""
    critical = make_finding(Severity.CRITICAL, reachable_by=0, blast_radius=0)
    low = make_finding(Severity.LOW, reachable_by=10, blast_radius=100, on_attack_path=True)

    assert critical.priority > low.priority


def test_priority_bands_are_ordered():
    high = make_finding(Severity.CRITICAL, reachable_by=8, blast_radius=90, on_attack_path=True)
    low = make_finding(Severity.LOW, reachable_by=0, blast_radius=0)

    assert high.priority_band == "P1"
    assert low.priority_band in ("P3", "P4")


def test_findings_are_returned_in_priority_order(enterprise_graph):
    findings = evaluate(enterprise_graph, {})
    priorities = [finding.priority for finding in findings]

    assert priorities == sorted(priorities, reverse=True)


def test_engine_attaches_graph_context(enterprise_graph):
    findings = evaluate(enterprise_graph, {})
    on_real_entities = [f for f in findings if enterprise_graph.has_node(f.entity)]

    assert on_real_entities
    assert any(finding.reachable_by > 0 for finding in on_real_entities)


# ── Posture scoring ───────────────────────────────────────────────────────────

def test_clean_environment_scores_full_marks():
    result = calculate_posture([])

    assert result["score"] == 100
    assert result["grade"] == "A"


def test_score_decreases_monotonically_with_findings():
    scores = [
        calculate_posture([make_finding(Severity.CRITICAL, f"E{i}", reachable_by=3, blast_radius=50)
                           for i in range(count)])["score"]
        for count in (0, 1, 3, 5, 10)
    ]

    assert scores == sorted(scores, reverse=True)
    assert len(set(scores)) == len(scores), "each additional finding must move the score"


def test_score_never_bottoms_out():
    """
    A score that hits zero cannot show improvement. Even a catastrophic
    environment must leave headroom for remediation to register.
    """
    catastrophic = [
        make_finding(Severity.CRITICAL, f"E{i}", reachable_by=10, blast_radius=100,
                     on_attack_path=True)
        for i in range(60)
    ]
    assert calculate_posture(catastrophic)["score"] > 0


def test_exposure_affects_the_score():
    isolated = [make_finding(Severity.HIGH, "A", reachable_by=0, blast_radius=0)]
    exposed = [make_finding(Severity.HIGH, "A", reachable_by=8, blast_radius=90,
                            on_attack_path=True)]

    assert calculate_posture(isolated)["score"] > calculate_posture(exposed)["score"]


def test_reachable_critical_prevents_an_a_grade():
    """Arithmetic must not hand out an A while a critical issue is exploitable."""
    result = calculate_posture(
        [make_finding(Severity.CRITICAL, "R", reachable_by=3, blast_radius=60, on_attack_path=True)]
    )
    assert result["grade"] != "A"


def test_category_breakdown_is_worst_first():
    findings = [
        make_finding(Severity.CRITICAL, "A"),
        make_finding(Severity.LOW, "B"),
    ]
    findings[1].category = Category.GOVERNANCE

    categories = calculate_posture(findings)["categories"]
    scores = [entry["score"] for entry in categories]

    assert scores == sorted(scores)


def test_headline_is_present_and_specific(enterprise_graph):
    result = calculate_posture(evaluate(enterprise_graph, {}), enterprise_graph.stats())

    assert result["headline"]
    assert str(result["score"]) in result["headline"]


# ── Compliance reporting ──────────────────────────────────────────────────────

def test_uncovered_controls_are_not_reported_as_passing():
    """
    The integrity property of the compliance view: never claim a control passes
    when no rule tested it.
    """
    report = compliance_report([])
    covered = assessable_controls()

    for framework in report["frameworks"]:
        for control in framework["controls"]:
            if control["id"] not in covered:
                assert control["status"] == "not_assessed", (
                    f"{control['id']} has no rule but reports {control['status']}"
                )


def test_compliance_rate_excludes_unassessed_controls():
    report = compliance_report([])

    for framework in report["frameworks"]:
        assert framework["assessed_controls"] == (
            framework["passed_controls"] + framework["failed_controls"]
        )
        assert framework["coverage_rate"] <= 100


def test_findings_mark_their_controls_as_failing(simple_graph):
    report = compliance_report(evaluate(simple_graph, {}))
    statuses = {
        control["id"]: control["status"]
        for framework in report["frameworks"]
        for control in framework["controls"]
    }

    # The escalation rule cites CIS-1.16, and simple_graph contains an escalation.
    assert statuses["CIS-1.16"] == "fail"


def test_clean_environment_passes_its_assessed_controls():
    report = compliance_report([])

    for framework in report["frameworks"]:
        assert framework["failed_controls"] == 0
        if framework["assessed_controls"]:
            assert framework["compliance_rate"] == 100


# ── Summary ───────────────────────────────────────────────────────────────────

def test_summary_counts_match_the_findings(enterprise_graph):
    findings = evaluate(enterprise_graph, {})
    summary = summarise(findings)

    assert summary["total"] == len(findings)
    assert sum(summary["by_severity"].values()) == len(findings)
    assert sum(summary["by_priority_band"].values()) == len(findings)


@pytest.mark.parametrize("severity", list(Severity))
def test_every_severity_has_a_weight(severity):
    assert severity.weight >= 0
    assert severity.rank >= 0
