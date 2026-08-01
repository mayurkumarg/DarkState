"""
The demo LocalStack lab contains the findings the documentation claims.

The README and docs/SETUP.md promise a specific set of misconfigurations. This
suite builds the graph from the same lab definition the seeding script uses and
asserts each one is actually detectable — so the documentation cannot silently
drift away from what the lab provisions.

It exercises the real collection logic (trust policy parsing, escalation
detection, resource extraction) without needing LocalStack running.
"""

import sys
from pathlib import Path

import pytest

from app.analysis.attack_paths import get_attack_paths
from app.analysis.blast_radius import get_blast_radius
from app.analysis.min_cut import get_minimum_cut
from app.analysis.shadow_admin import get_shadow_admins
from app.analysis.trust_loops import get_trust_loops
from app.graph.model import EdgeType, NodeType
from app.parsers.escalation_registry import get_method
from app.parsers.policy_parser import extract_resource_names, parse_policy
from app.services.cloud_collector import _name_from_arn, _resource_type
from tests.conftest import build_graph

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

lab = pytest.importorskip("lab_definition", reason="scripts/lab_definition.py is not importable")


def _build_lab_graph():
    """
    Build the graph the collector would produce from the lab definition.

    Mirrors CloudCollector: trust policies become CAN_ASSUME edges, policy
    documents are parsed for escalations, and resource ARNs become Resource
    nodes with HAS_ACCESS edges.
    """
    user_names = [user["name"] for user in lab.USERS]
    role_names = [role["name"] for role in lab.ROLES]
    principals = set(user_names) | set(role_names)

    nodes = [{"type": NodeType.USER, "name": name} for name in user_names]
    nodes += [{"type": NodeType.ROLE, "name": name} for name in role_names]

    relationships = []
    resources = {}

    # ── Trust policies -> CAN_ASSUME ──────────────────────────────────────────
    for role in lab.ROLES:
        for statement in role["trust"]["Statement"]:
            if statement.get("Effect") != "Allow":
                continue
            for arn in _principal_arns(statement.get("Principal", {})):
                source = _name_from_arn(arn)
                if source in principals and source != role["name"]:
                    relationships.append({"from": source, "to": role["name"]})

    # ── Group membership grants the group's assume-role permissions ───────────
    group_policies = {group["name"]: group["policies"] for group in lab.GROUPS}
    for user in lab.USERS:
        for group_name in user["groups"]:
            for document in group_policies[group_name].values():
                for target in _assume_targets(document, principals):
                    relationships.append({"from": user["name"], "to": target})

    # ── Inline role policies -> CAN_ASSUME, CAN_ESCALATE, HAS_ACCESS ──────────
    privileged = [
        name for name in role_names
        if any(hint in name.lower() for hint in ("admin", "root", "power"))
    ]

    for role in lab.ROLES:
        for document in role["policies"].values():
            for target in _assume_targets(document, principals):
                if target != role["name"]:
                    relationships.append({"from": role["name"], "to": target})

            analysis = parse_policy(document)
            for method in analysis.get("escalation_methods", []):
                for target in privileged:
                    if target != role["name"]:
                        relationships.append(
                            {
                                "from": role["name"],
                                "to": target,
                                "type": EdgeType.CAN_ESCALATE,
                                "method_id": method["method_id"],
                            }
                        )

            for arn in extract_resource_names(document):
                name = _name_from_arn(arn)
                if name and name not in principals:
                    resources[name] = _resource_type(arn)
                    relationships.append(
                        {"from": role["name"], "to": name, "type": EdgeType.HAS_ACCESS}
                    )

    nodes += [
        {"type": NodeType.RESOURCE, "name": name, "resource_type": kind}
        for name, kind in resources.items()
    ]

    # Deduplicate while preserving order.
    seen = set()
    unique = []
    for rel in relationships:
        key = (rel["from"], rel["to"], rel.get("type", EdgeType.CAN_ASSUME), rel.get("method_id"))
        if key not in seen:
            seen.add(key)
            unique.append(rel)

    return build_graph(nodes, unique, scenario=lab.SCENARIO_NAME)


def _principal_arns(principal):
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, list):
        return principal
    if isinstance(principal, dict):
        flattened = []
        for value in principal.values():
            flattened.extend(value if isinstance(value, list) else [value])
        return flattened
    return []


def _assume_targets(document, principals):
    """Roles a policy grants sts:AssumeRole against."""
    targets = []
    for statement in document.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        actions = statement.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if not any("assumerole" in action.lower() for action in actions):
            continue
        arns = statement.get("Resource", [])
        arns = [arns] if isinstance(arns, str) else arns
        for arn in arns:
            name = _name_from_arn(arn)
            if name in principals:
                targets.append(name)
    return targets


@pytest.fixture(scope="module")
def demo_graph():
    return _build_lab_graph()


# ── Structure ─────────────────────────────────────────────────────────────────

def test_lab_defines_the_documented_identities(demo_graph):
    assert set(demo_graph.users) == {user["name"] for user in lab.USERS}
    assert set(demo_graph.roles) == {role["name"] for role in lab.ROLES}


def test_every_trust_principal_resolves_to_a_real_identity():
    """A trust policy naming a role that does not exist is a broken lab."""
    names = {user["name"] for user in lab.USERS} | {role["name"] for role in lab.ROLES}

    for role in lab.ROLES:
        for statement in role["trust"]["Statement"]:
            for arn in _principal_arns(statement.get("Principal", {})):
                if arn.startswith("arn:aws:iam:") and ":role/" in arn or ":user/" in arn:
                    assert _name_from_arn(arn) in names, f"{role['name']} trusts unknown {arn}"


def test_lab_produces_escalation_edges(demo_graph):
    """The whole point of the lab is that escalation is detectable."""
    assert any(edge.is_escalation for edge in demo_graph.edges)


# ── Documented finding 1: escalation via policy versioning ────────────────────

def test_devuser_reaches_admin_through_supportrole(demo_graph):
    result = get_attack_paths(demo_graph, "DevUser", page_size=50)
    targets = {path["target"] for path in result["paths"]}

    assert "SupportRole" in targets, "DevUser should reach SupportRole via DevRole"
    assert "AdminRole" in targets, "SupportRole holds iam:CreatePolicyVersion"
    assert result["risk_level"] == "CRITICAL"


def test_supportrole_escalation_is_policy_versioning(demo_graph):
    escalations = [
        edge for edge in demo_graph.edges
        if edge.source == "SupportRole" and edge.is_escalation
    ]

    assert escalations, "SupportRole must carry an escalation edge"
    method = get_method(escalations[0].method_id)
    assert "policy version" in method["name"].lower()
    assert method["severity"] == "CRITICAL"


# ── Documented finding 2: escalation via PassRole ─────────────────────────────

def test_contractor_escalates_through_buildrole(demo_graph):
    result = get_attack_paths(demo_graph, "Contractor", page_size=50)
    targets = {path["target"] for path in result["paths"]}

    assert "BuildRole" in targets
    assert any(path["uses_escalation"] for path in result["paths"])


def test_buildrole_holds_passrole_escalation():
    document = next(role for role in lab.ROLES if role["name"] == "BuildRole")["policies"]["BuildPipeline"]
    analysis = parse_policy(document)

    assert analysis["escalation_methods"], "PassRole plus compute creation is an escalation"


# ── Documented finding 3: escalation via policy attachment ────────────────────

def test_deployrole_holds_attach_policy_escalation():
    document = next(role for role in lab.ROLES if role["name"] == "DeployRole")["policies"]["DeployAutomation"]
    analysis = parse_policy(document)

    permissions = {
        permission
        for method in analysis["escalation_methods"]
        for permission in method.get("permissions_found", [])
    }
    assert any("attachrolepolicy" in permission for permission in permissions)


# ── Documented finding 4: circular trust ──────────────────────────────────────

def test_analytics_and_data_roles_form_a_cycle(demo_graph):
    result = get_trust_loops(demo_graph)

    assert result["total_loops"] >= 1
    cycles = [set(loop["nodes"]) for loop in result["loops"]]
    assert any({"AnalyticsRole", "DataRole"} <= cycle for cycle in cycles)


# ── Documented finding 5: shadow admin ────────────────────────────────────────

def test_shadow_admins_exclude_named_admins(demo_graph):
    result = get_shadow_admins(demo_graph)

    for entry in result["shadow_admins"]:
        assert "admin" not in entry["name"].lower()


# ── Documented finding 6: the control identity ────────────────────────────────

def test_auditor_scores_far_below_devuser(demo_graph):
    """AuditorUser reaches only ReadOnlyRole and must rank as low risk."""
    auditor = get_blast_radius(demo_graph, "AuditorUser")
    developer = get_blast_radius(demo_graph, "DevUser")

    assert auditor["blast_radius_score"] < developer["blast_radius_score"]
    assert auditor["closest_highpriv_role"] is None
    assert auditor["risk_level"] in ("LOW", "MEDIUM")


# ── Remediation works on the lab ──────────────────────────────────────────────

def test_minimum_cut_disconnects_admin_in_the_lab(demo_graph):
    result = get_minimum_cut(demo_graph, "AdminRole")

    assert result["total_attack_paths"] > 0, "somebody must reach AdminRole"
    assert result["cut_size"] > 0

    removed = {(entry["from"], entry["to"]) for entry in result["minimum_cut"]}
    pruned = build_graph(
        nodes=[
            {"name": node.name, "type": node.type} for node in demo_graph.nodes.values()
        ],
        relationships=[
            {"from": edge.source, "to": edge.target, "type": edge.type, "method_id": edge.method_id}
            for edge in demo_graph.edges
            if (edge.source, edge.target) not in removed
        ],
    )

    assert not any(pruned.can_reach(user, "AdminRole") for user in pruned.users)
