from fastapi import APIRouter
from app.database.neo4j_connection import neo4j_db

router = APIRouter()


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
