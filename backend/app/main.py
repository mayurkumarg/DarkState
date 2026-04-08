from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Dict

from app.database.neo4j_connection import neo4j_db
from app.services.cloud_collector import CloudCollector
from app.services.scenario_builder import ScenarioBuilder


app = FastAPI(title="DarkState Security Engine")

collector = CloudCollector()
builder = ScenarioBuilder()


class Scenario(BaseModel):
    scenario_name: str
    nodes: List[Dict]
    relationships: List[Dict]


@app.get("/")
def root():
    return {"message": "DarkState Backend Running"}


@app.get("/test-neo4j")
def test_neo4j():
    try:
        query = "RETURN 'Neo4j Connected Successfully' AS message"
        result = neo4j_db.run_query(query)
        return result
    except Exception as e:
        return {"error": str(e)}


@app.get("/cloud/users")
def get_users():
    users = collector.list_users()
    return {"users": users}


@app.get("/cloud/roles")
def get_roles():
    roles = collector.list_roles()
    return {"roles": roles}


@app.get("/build-relationships")
def build_relationships():
    collector.create_test_relationships()
    return {"status": "relationships created"}


@app.post("/scenario/build")
def build_scenario(data: Scenario):
    result = builder.build_scenario(data.model_dump())
    return result


@app.get("/scenario/{scenario_name}")
def get_scenario(scenario_name: str):
    query_nodes = """
    MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(n)
    RETURN n.name AS name, labels(n) AS labels
    """

    query_rels = """
    MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a)-[r]->(b)
    RETURN a.name AS from, type(r) AS rel, b.name AS to
    """

    try:
        nodes = neo4j_db.run_query(query_nodes, {"scenario_name": scenario_name})
        rels = neo4j_db.run_query(query_rels, {"scenario_name": scenario_name})
        return {"nodes": nodes, "relationships": rels}
    except Exception as e:
        return {"error": str(e)}


@app.delete("/scenario/{scenario_name}")
def delete_scenario(scenario_name: str):
    try:
        builder.graph.delete_scenario_and_contents(scenario_name)
        return {"status": "scenario deleted"}
    except Exception as e:
        return {"error": str(e)}


@app.delete("/graph/clear")
def clear_graph():
    try:
        # remove everything in the database
        neo4j_db.run_query("MATCH (n) DETACH DELETE n")

        # verify
        res = neo4j_db.run_query("MATCH (n) RETURN count(n) AS cnt")
        return {"status": "cleared", "verify": res}
    except Exception as e:
        return {"error": str(e)}


@app.get("/node/count/{name}")
def node_count(name: str):
    try:
        query = "MATCH (n {name:$name}) RETURN count(n) AS cnt"
        res = neo4j_db.run_query(query, {"name": name})
        return {"value": res}
    except Exception as e:
        return {"error": str(e)}


@app.get("/scenarios")
def list_scenarios():
    """List all Scenario nodes with counts of contained nodes and relationships."""
    try:
        query = """
        MATCH (s:Scenario)
        OPTIONAL MATCH (s)-[:CONTAINS]->(n)
        OPTIONAL MATCH (s)-[:CONTAINS]->(a)-[r]->(b)
        WITH s, COUNT(DISTINCT n) AS nodeCount, COUNT(r) AS relCount
        RETURN s.name AS name, nodeCount AS nodes, relCount AS relationships
        ORDER BY s.name
        """

        res = neo4j_db.run_query(query)
        return {"value": res}
    except Exception as e:
        return {"error": str(e)}



# Links You Use

# Backend docs:

# http://localhost:8000/docs

# Users API:

# http://localhost:8000/cloud/users

# Roles API:

# http://localhost:8000/cloud/roles

# Build relationships:

# http://localhost:8000/build-relationships

# Neo4j browser:

# http://localhost:7474