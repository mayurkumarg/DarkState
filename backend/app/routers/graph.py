from typing import Optional
from fastapi import APIRouter
from app.database.neo4j_connection import neo4j_db

router = APIRouter()


@router.get("/graph")
def get_graph(scenario_name: Optional[str] = None):
    """Return all nodes and relationships, optionally scoped to a scenario."""
    try:
        if scenario_name:
            nodes_query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(n)
            RETURN n.name AS id, n.name AS name, labels(n) AS labels
            """
            rels_query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a)-[r]->(b)
            WHERE NOT b:Scenario
            RETURN a.name AS source, b.name AS target, type(r) AS type,
                   r.method_name AS method_name, r.severity AS severity
            """
            nodes = neo4j_db.run_query(nodes_query, {"scenario_name": scenario_name})
            rels  = neo4j_db.run_query(rels_query,  {"scenario_name": scenario_name})
        else:
            nodes_query = """
            MATCH (n) WHERE NOT n:Scenario
            RETURN n.name AS id, n.name AS name, labels(n) AS labels
            LIMIT 300
            """
            rels_query = """
            MATCH (a)-[r]->(b)
            WHERE NOT a:Scenario AND NOT b:Scenario
            RETURN a.name AS source, b.name AS target, type(r) AS type,
                   r.method_name AS method_name, r.severity AS severity
            LIMIT 500
            """
            nodes = neo4j_db.run_query(nodes_query)
            rels  = neo4j_db.run_query(rels_query)
        return {"nodes": nodes, "edges": rels}
    except Exception as e:
        return {"error": str(e)}


@router.delete("/graph/clear")
def clear_graph():
    try:
        neo4j_db.run_query("MATCH (n) DETACH DELETE n")
        res = neo4j_db.run_query("MATCH (n) RETURN count(n) AS cnt")
        return {"status": "cleared", "verify": res}
    except Exception as e:
        return {"error": str(e)}


@router.get("/node/count/{name}")
def node_count(name: str):
    try:
        query = "MATCH (n {name:$name}) RETURN count(n) AS cnt"
        res = neo4j_db.run_query(query, {"name": name})
        return {"value": res}
    except Exception as e:
        return {"error": str(e)}
