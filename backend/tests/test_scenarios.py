"""Scenario build / list / delete tests (uses real Neo4j service)."""

_MINI_SCENARIO = {
    "scenario_name": "CI_TestScenario",
    "nodes": [
        {"type": "User", "name": "ci_user"},
        {"type": "Role", "name": "ci_role"},
    ],
    "relationships": [
        {"from": "ci_user", "to": "ci_role", "type": "CAN_ASSUME"},
    ],
}


def test_build_scenario(client):
    r = client.post("/scenario/build", json=_MINI_SCENARIO)
    assert r.status_code == 200
    body = r.json()
    # Accept either a success key or no error key
    assert "error" not in body


def test_scenario_appears_in_list(client):
    # Build first (idempotent)
    client.post("/scenario/build", json=_MINI_SCENARIO)

    r = client.get("/scenarios")
    assert r.status_code == 200
    names = [s["name"] for s in r.json().get("value", [])]
    assert "CI_TestScenario" in names


def test_scenario_node_count(client):
    client.post("/scenario/build", json=_MINI_SCENARIO)
    r = client.get("/scenarios")
    scenarios = {s["name"]: s for s in r.json().get("value", [])}
    assert "CI_TestScenario" in scenarios
    assert scenarios["CI_TestScenario"]["nodes"] >= 2


def test_delete_scenario(client):
    client.post("/scenario/build", json=_MINI_SCENARIO)
    r = client.delete("/scenario/CI_TestScenario")
    assert r.status_code in (200, 204)

    # Confirm it's gone
    r2 = client.get("/scenarios")
    names = [s["name"] for s in r2.json().get("value", [])]
    assert "CI_TestScenario" not in names
