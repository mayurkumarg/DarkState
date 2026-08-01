"""
The finding model.

A finding is one concrete, actionable security problem attached to one entity.
Unlike an attack path — which describes a route — a finding describes a
*condition* that should be fixed, in the form an engineer can act on and an
auditor can check.

Every finding carries:
  severity     how bad the condition is in isolation
  exposure     how reachable the affected entity is, from the graph
  priority     the two combined — what to actually fix first
  evidence     the specific facts that triggered it, so it can be verified
  remediation  what to do, including a runnable command where one exists
  controls     the compliance controls it fails
"""

from dataclasses import dataclass, field
from enum import Enum

from app.findings import compliance


class Severity(str, Enum):
    """How dangerous the condition is, independent of who can reach it."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        return {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}[self.value]

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[self.value]


class Category(str, Enum):
    """Grouping used by the dashboard and the compliance report."""

    PRIVILEGE_ESCALATION = "Privilege escalation"
    EXCESSIVE_PERMISSIONS = "Excessive permissions"
    TRUST_RELATIONSHIPS = "Trust relationships"
    CREDENTIAL_HYGIENE = "Credential hygiene"
    AUTHENTICATION = "Authentication"
    DATA_EXPOSURE = "Data exposure"
    GOVERNANCE = "Governance"


@dataclass
class Finding:
    """One security problem on one entity."""

    rule_id: str
    title: str
    severity: Severity
    category: Category
    entity: str
    entity_type: str
    #: One sentence stating what is wrong.
    summary: str
    #: Why it matters — the consequence, not a restatement of the condition.
    rationale: str
    #: What to do about it.
    remediation: str
    #: The facts that triggered this finding, so a reviewer can verify it.
    evidence: dict = field(default_factory=dict)
    #: A runnable command, where one exists.
    remediation_command: str | None = None
    control_ids: list[str] = field(default_factory=list)

    # ── Graph-derived context, filled in by the engine ────────────────────────

    #: Number of distinct users who can reach the affected entity.
    reachable_by: int = 0
    #: Blast radius score of the affected entity, 0-100.
    blast_radius: int = 0
    #: Whether the entity sits on a path to a privileged role.
    on_attack_path: bool = False

    @property
    def exposure(self) -> int:
        """
        How exposed the affected entity is, 0-100.

        This is what separates DarkState from a flat configuration scanner. The
        same misconfiguration on an isolated service role and on a role every
        developer can assume are not the same problem, and should not be
        presented as though they were.
        """
        score = min(self.reachable_by * 12, 45)
        score += min(self.blast_radius // 2, 40)
        if self.on_attack_path:
            score += 15
        return min(score, 100)

    @property
    def priority(self) -> int:
        """
        Remediation priority, 0-100.

        Severity dominates — a critical condition is worth fixing even where
        exposure is low — but exposure decides the order within a severity band,
        which is where flat scanners leave the engineer guessing.
        """
        return min(int(self.severity.weight * 1.5 + self.exposure * 0.4), 100)

    @property
    def priority_band(self) -> str:
        if self.priority >= 70:
            return "P1"
        if self.priority >= 45:
            return "P2"
        if self.priority >= 25:
            return "P3"
        return "P4"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "entity": self.entity,
            "entity_type": self.entity_type,
            "summary": self.summary,
            "rationale": self.rationale,
            "remediation": self.remediation,
            "remediation_command": self.remediation_command,
            "evidence": self.evidence,
            "compliance": compliance.resolve(self.control_ids),
            "exposure": self.exposure,
            "priority": self.priority,
            "priority_band": self.priority_band,
            "reachable_by": self.reachable_by,
            "blast_radius": self.blast_radius,
            "on_attack_path": self.on_attack_path,
        }
