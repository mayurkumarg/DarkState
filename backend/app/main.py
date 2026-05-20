import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import scenarios, cloud, graph, analysis, parsers, auth
from app.database.neo4j_connection import neo4j_db

app = FastAPI(
    title="DarkState Security Engine",
    swagger_ui_parameters={"syntaxHighlight": False},
    docs_url="/docs",
    redoc_url="/redoc",
)

_origins_env = os.getenv("ALLOWED_ORIGINS", "*")
_allowed_origins = [o.strip() for o in _origins_env.split(",")] if _origins_env != "*" else ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=_origins_env != "*",
)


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


app.include_router(auth.router)
app.include_router(cloud.router)
app.include_router(scenarios.router)
app.include_router(graph.router)
app.include_router(analysis.router)
app.include_router(parsers.router)


@app.get("/scenarios")
def list_scenarios():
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
