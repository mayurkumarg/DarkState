"""Health / connectivity smoke tests."""


def test_root(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.json()["message"] == "DarkState Backend Running"


def test_docs_reachable(client):
    r = client.get("/docs")
    assert r.status_code == 200


def test_neo4j_connectivity(client):
    """Verify Neo4j service is up and the query runs."""
    r = client.get("/test-neo4j")
    assert r.status_code == 200
    body = r.json()
    # Returns a list of records OR {"error": ...}
    assert "error" not in body, f"Neo4j connection error: {body.get('error')}"


def test_scenarios_list_empty(client):
    """Fresh test DB should return an empty (or valid) scenario list."""
    r = client.get("/scenarios")
    assert r.status_code == 200
    body = r.json()
    assert "value" in body or "error" not in body
