"""
API-level tests.

The graph loader is patched so these exercise routing, validation, auth, and
error shaping without needing Neo4j or MongoDB running.
"""

import pytest
from fastapi.testclient import TestClient

from app.api import deps
from app.core.security import create_access_token
from app.graph.model import EdgeType, NodeType
from app.main import app
from tests.conftest import build_graph


def _fixture_graph():
    """The same shape as the `simple_graph` fixture, built once for the module."""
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


@pytest.fixture(scope="module")
def api_graph():
    return _fixture_graph()


@pytest.fixture(scope="module")
def client(api_graph):
    """
    A client whose analysis routes resolve to an in-memory graph.

    Module-scoped: the application lifespan probes Neo4j and MongoDB, and
    letting those connection attempts time out once per test dominated the
    suite's runtime.
    """
    app.dependency_overrides[deps.analysis_graph] = lambda: api_graph
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def auth_headers():
    return {"Authorization": f"Bearer {create_access_token('user-1', 'tenant-1')}"}


# ── Diagnostics ───────────────────────────────────────────────────────────────

def test_root_reports_the_service(client):
    body = client.get("/").json()

    assert body["service"] == "DarkState Security Engine"
    assert body["status"] == "operational"


def test_liveness_is_cheap(client):
    assert client.get("/health").status_code == 200


def test_openapi_document_builds(client):
    """A malformed route signature would surface here rather than at runtime."""
    schema = client.get("/openapi.json").json()

    assert "/api/analysis/attack-paths/{username}" in schema["paths"]
    assert "/api/analysis/minimum-cut" in schema["paths"]


# ── Analysis routes ───────────────────────────────────────────────────────────

def test_attack_paths_route(client):
    body = client.get("/api/analysis/attack-paths/DevUser").json()

    assert body["username"] == "DevUser"
    assert "AdminRole" in {path["target"] for path in body["paths"]}


def test_blast_radius_route(client):
    body = client.get("/api/analysis/blast-radius/DevUser").json()

    assert body["blast_radius_score"] > 0
    assert body["explanation"]


def test_minimum_cut_route(client):
    body = client.get("/api/analysis/minimum-cut?target=AdminRole").json()

    assert body["cut_size"] >= 1
    assert body["minimum_cut"][0]["aws_fix"]


def test_summary_route_aggregates(client):
    body = client.get("/api/analysis/summary").json()

    assert body["graph"]["users"] == 2
    assert "overall_risk" in body
    assert isinstance(body["riskiest_identities"], list)


def test_trust_loops_route(client):
    assert client.get("/api/analysis/trust-loops").json()["total_loops"] == 0


def test_simulate_rejects_unknown_identity(client, api_graph, monkeypatch):
    monkeypatch.setattr("app.api.routes.analysis.load_graph_or_404", lambda _: api_graph)

    response = client.post("/api/analysis/simulate", json={"from": "Ghost", "to": "AdminRole"})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "validation_error"


# ── Validation and error shaping ──────────────────────────────────────────────

def test_invalid_username_is_rejected(client):
    response = client.get("/api/analysis/attack-paths/bad;name")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "validation_error"


def test_page_size_over_limit_is_rejected(client):
    assert client.get("/api/analysis/attack-paths/DevUser?page_size=9999").status_code == 400


def test_unknown_route_uses_the_error_envelope(client):
    body = client.get("/api/does-not-exist").json()

    assert body["error"]["code"] == "not_found"


def test_malformed_body_lists_the_offending_fields(client):
    response = client.post("/api/analysis/delta", json={"baseline_scenario": "only-one"})

    assert response.status_code == 400
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert any("updated_scenario" in detail["field"] for detail in body["error"]["details"])


# ── Authentication ────────────────────────────────────────────────────────────

def test_protected_route_requires_a_token(client):
    response = client.get("/api/auth/me")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"


def test_bad_token_is_rejected(client):
    response = client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"})

    assert response.status_code == 401


def test_graph_clear_requires_authentication(client):
    """This endpoint wipes the database — it must never be anonymous."""
    assert client.delete("/api/graph/clear").status_code == 401


def test_signup_rejects_a_weak_password(client):
    response = client.post(
        "/api/auth/signup", json={"email": "a@b.com", "password": "short", "name": "A"}
    )

    assert response.status_code == 400


# ── Policy parsing ────────────────────────────────────────────────────────────

def test_policy_parse_detects_escalation(client):
    response = client.post(
        "/api/policies/parse",
        json={
            "policy_document": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": "*"}
                ],
            }
        },
    )

    body = response.json()
    assert response.status_code == 200
    assert body["escalation_methods"]
    assert body["risk_level"] in ("CRITICAL", "HIGH")


def test_policy_parse_rejects_a_malformed_document(client):
    response = client.post("/api/policies/parse", json={"policy_document": {"Version": "2012-10-17"}})

    assert response.status_code == 400


def test_escalation_registry_is_exposed(client):
    body = client.get("/api/policies/escalation-methods").json()

    assert body["total"] >= 25
    assert body["methods"][0]["name"]
