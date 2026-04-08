from fastapi import APIRouter
from app.database.neo4j_connection import neo4j_db
from app.services.scenario_builder import ScenarioBuilder
from app.models.schemas import ScenarioRequest

router = APIRouter()
builder = ScenarioBuilder()


@router.post("/scenario/build")
def build_scenario(data: ScenarioRequest):
    result = builder.build_scenario(data.model_dump())
    return result


@router.get("/scenario/{scenario_name}")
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


@router.delete("/scenario/{scenario_name}")
def delete_scenario(scenario_name: str):
    try:
        builder.graph.delete_scenario_and_contents(scenario_name)
        return {"status": "scenario deleted"}
    except Exception as e:
        return {"error": str(e)}


