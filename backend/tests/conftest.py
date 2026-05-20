"""
Shared pytest fixtures for DarkState backend tests.

Neo4j  — provided as a GitHub Actions service container (bolt://localhost:7687)
MongoDB — provided as a GitHub Actions service container (localhost:27017)
Both are set via env vars in backend-tests.yml.
"""
import os
import pytest
from fastapi.testclient import TestClient

# Point to test DB before importing app so config picks it up
os.environ.setdefault("NEO4J_URI",      "bolt://localhost:7687")
os.environ.setdefault("NEO4J_USER",     "neo4j")
os.environ.setdefault("NEO4J_PASSWORD", "darkstate123")
os.environ.setdefault("MONGO_URI",      "mongodb://localhost:27017")
os.environ.setdefault("MONGO_DB",       "darkstate_test")
os.environ.setdefault("JWT_SECRET",     "ci-test-secret")
os.environ.setdefault("USE_REAL_AWS",   "false")
os.environ.setdefault("REDIS_URL",      "")          # disable Redis in tests


@pytest.fixture(scope="session")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def auth_headers(client):
    """Register a test user and return Bearer headers."""
    email = "ci_test@darkstate.local"
    password = "CI_test_pass_1!"

    # Try signup (ignore 400 if user already exists from a previous run)
    client.post("/auth/signup", json={"email": email, "password": password, "name": "CI Tester"})

    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, f"Login failed: {r.text}"
    token = r.json()["token"]
    return {"Authorization": f"Bearer {token}"}
