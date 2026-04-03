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