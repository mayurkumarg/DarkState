"""
Security posture scoring.

Reduces an entire environment to one number and a letter grade, so a team can
answer "are we getting better?" without reading every finding.

Scoring model
    Each finding contributes a deduction weighted by severity *and* by how
    exposed the affected entity is. Deductions have diminishing returns within
    a severity band — the tenth medium-severity finding says much less about an
    account than the first did.

    The damped total is then mapped through exponential decay rather than
    subtracted directly. Subtraction bottoms out: a deliberately vulnerable
    environment scores 0, and so does one twice as bad, so the number cannot
    distinguish between them and cannot show that remediation is working until
    the account is nearly clean. Decay keeps every improvement visible, because
    the score responds to change at every point on the curve.

The grade bands are deliberately demanding. An account with any reachable
critical finding cannot score an A.
"""

import math

from app.findings.model import Category, Finding, Severity

#: Deduction for the first finding at each severity, before exposure weighting.
BASE_DEDUCTION = {
    Severity.CRITICAL: 22.0,
    Severity.HIGH: 11.0,
    Severity.MEDIUM: 4.5,
    Severity.LOW: 1.5,
    Severity.INFO: 0.0,
}

#: How strongly exposure scales a deduction. At exposure 0 a finding costs 60%
#: of its base; at exposure 100 it costs 140%.
EXPOSURE_FLOOR = 0.6
EXPOSURE_RANGE = 0.8

#: Decay constant for the damped total -> score mapping.
#: Calibrated so one reachable critical lands near 79, three near 58, and a
#: badly misconfigured estate near 20 — bad, unmistakably, but still able to
#: register improvement.
DECAY_CONSTANT = 105.0

GRADE_BANDS = [
    (90, "A", "Strong"),
    (80, "B", "Good"),
    (70, "C", "Fair"),
    (55, "D", "Weak"),
    (0, "F", "Critical"),
]


def _weighted_deduction(finding: Finding) -> float:
    base = BASE_DEDUCTION[finding.severity]
    exposure_multiplier = EXPOSURE_FLOOR + (finding.exposure / 100) * EXPOSURE_RANGE
    return base * exposure_multiplier


def _score_from_deduction(deduction: float) -> int:
    """
    Map a damped deduction total onto 0-100 by exponential decay.

    Asymptotic to zero, so the score never bottoms out and every fix moves it.
    """
    return max(0, min(100, round(100 * math.exp(-deduction / DECAY_CONSTANT))))


def _damped_total(deductions: list[float]) -> float:
    """
    Sum deductions with diminishing returns.

    The nth finding in a band contributes 1/sqrt(n) of its weight, so the first
    few dominate and a long tail cannot drive the score to zero on its own.
    """
    ordered = sorted(deductions, reverse=True)
    return sum(value / math.sqrt(index + 1) for index, value in enumerate(ordered))


def calculate_posture(findings: list[Finding], graph_stats: dict | None = None) -> dict:
    """Compute the overall posture score, grade, and category breakdown."""
    if not findings:
        return _clean_result(graph_stats)

    by_severity: dict[Severity, list[float]] = {}
    for finding in findings:
        by_severity.setdefault(finding.severity, []).append(_weighted_deduction(finding))

    total_deduction = sum(_damped_total(values) for values in by_severity.values())
    score = _score_from_deduction(total_deduction)

    grade, label = next(
        (grade, label) for threshold, grade, label in GRADE_BANDS if score >= threshold
    )

    # An account with a reachable critical finding cannot be graded A, whatever
    # the arithmetic says — the score is a summary, not an excuse.
    critical_and_reachable = [
        finding
        for finding in findings
        if finding.severity is Severity.CRITICAL and finding.exposure >= 40
    ]
    if critical_and_reachable and grade == "A":
        grade, label = "B", "Good"

    return {
        "score": score,
        "grade": grade,
        "grade_label": label,
        "total_findings": len(findings),
        "categories": _category_breakdown(findings),
        "severity_counts": {
            level.value: sum(1 for f in findings if f.severity is level) for level in Severity
        },
        "critical_reachable": len(critical_and_reachable),
        "graph": graph_stats or {},
        "headline": _headline(score, grade, findings, critical_and_reachable),
    }


def _category_breakdown(findings: list[Finding]) -> list[dict]:
    """Per-category scores, so the dashboard can show where the weakness is."""
    breakdown = []

    for category in Category:
        in_category = [finding for finding in findings if finding.category is category]
        deduction = _damped_total([_weighted_deduction(f) for f in in_category])
        score = _score_from_deduction(deduction)

        worst = max(
            (finding.severity for finding in in_category),
            key=lambda severity: severity.rank,
            default=None,
        )

        breakdown.append(
            {
                "category": category.value,
                "score": score,
                "findings": len(in_category),
                "worst_severity": worst.value if worst else None,
            }
        )

    breakdown.sort(key=lambda entry: entry["score"])
    return breakdown


def _headline(score: int, grade: str, findings: list[Finding], critical: list[Finding]) -> str:
    """One sentence a non-specialist can act on."""
    if not findings:
        return "No security findings were detected in this environment."

    worst = findings[0]

    if critical:
        return (
            f"Grade {grade} ({score}/100). {len(critical)} critical issue"
            f"{'s are' if len(critical) != 1 else ' is'} both severe and reachable — start with "
            f"{worst.entity}, which {worst.reachable_by} identit"
            f"{'ies' if worst.reachable_by != 1 else 'y'} can reach."
        )

    return (
        f"Grade {grade} ({score}/100) across {len(findings)} finding"
        f"{'s' if len(findings) != 1 else ''}. The highest-priority item is "
        f"{worst.title.lower()}."
    )


def _clean_result(graph_stats: dict | None) -> dict:
    return {
        "score": 100,
        "grade": "A",
        "grade_label": "Strong",
        "total_findings": 0,
        "categories": [
            {"category": category.value, "score": 100, "findings": 0, "worst_severity": None}
            for category in Category
        ],
        "severity_counts": {level.value: 0 for level in Severity},
        "critical_reachable": 0,
        "graph": graph_stats or {},
        "headline": "No security findings were detected in this environment.",
    }
