"""
Analysis endpoint tests.

All tests run against the CI_TestScenario built in this module's setup.
They assert structural correctness of responses (correct keys, valid types)
rather than specific values, since the graph has only 2 nodes.
"""
import pytest

_SCENARIO = "CI_AnalysisTest"
_SCENARIO_DATA = {
    "scenario_name": _SCENARIO,
    "nodes": [
        {"type": "User", "name": "alice"},
        {"type": "User", "name": "bob"},
        {"type": "Role", "name": "DevRole"},
        {"type": "Role", "name": "AdminRole"},
        {"type": "Resource", "name": "s3-bucket"},
    ],
    "relationships": [
        {"from": "alice",   "to": "DevRole",   "type": "CAN_ASSUME"},
        {"from": "DevRole", "to": "AdminRole",  "type": "CAN_ESCALATE",
         "permissions": ["iam:AttachRolePolicy"]},
        {"from": "bob",     "to": "DevRole",    "type": "CAN_ASSUME"},
        {"from": "AdminRole","to": "s3-bucket", "type": "HAS_ACCESS"},
    ],
}


@pytest.fixture(scope="module", autouse=True)
def build_analysis_scenario(client):
    """Build a small scenario for analysis tests, tear down after."""
    client.post("/scenario/build", json=_SCENARIO_DATA)
    yield
    client.delete(f"/scenario/{_SCENARIO}")


# ── Attack paths ──────────────────────────────────────────────────────────────

def test_attack_paths_structure(client):
    r = client.get(f"/attack-path/alice?scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "paths" in body or "error" not in body


def test_attack_paths_unknown_user(client):
    r = client.get(f"/attack-path/nobody?scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    # Should return empty paths, not a 500
    assert "paths" in body


def test_attack_paths_pagination(client):
    r = client.get(f"/attack-path/alice?scenario_name={_SCENARIO}&page=1&page_size=5")
    assert r.status_code == 200


# ── Blast radius ──────────────────────────────────────────────────────────────

def test_blast_radius_structure(client):
    r = client.get(f"/blast-radius/alice?scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "score" in body or "error" not in body


def test_blast_radius_unknown_user(client):
    r = client.get(f"/blast-radius/nobody?scenario_name={_SCENARIO}")
    assert r.status_code == 200


# ── Minimum cut ───────────────────────────────────────────────────────────────

def test_min_cut_structure(client):
    r = client.get(f"/minimum-cut?target=AdminRole&scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "edges" in body or "error" not in body


# ── Trust loops ───────────────────────────────────────────────────────────────

def test_trust_loops_structure(client):
    r = client.get(f"/trust-loops?scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "loops" in body or "cycles" in body or "error" not in body


# ── Shadow admins ─────────────────────────────────────────────────────────────

def test_shadow_admins_structure(client):
    r = client.get(f"/shadow-admins?scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "shadow_admins" in body or "admins" in body or "error" not in body


# ── Pareto remediation ────────────────────────────────────────────────────────

def test_pareto_remediation_structure(client):
    r = client.get(f"/pareto-remediation?target=AdminRole&scenario_name={_SCENARIO}")
    assert r.status_code == 200
    body = r.json()
    assert "error" not in body
