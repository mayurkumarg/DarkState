"""
DarkState Backend - Production-Grade Security Analysis Engine.
FastAPI application with comprehensive error handling, logging, and validation.
"""

import logging
import os
from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# Initialize logging first
from app.logging_config import logger_api, get_logger

# Then import everything else
from app.routers import scenarios, cloud, graph, analysis, parsers, auth
from app.database.neo4j_connection import neo4j_db, Neo4jConnectionError

logger = get_logger("darkstate.main")

# ── FastAPI Application Setup ──────────────────────────────────────────────────

app = FastAPI(
    title="DarkState Security Engine",
    description="Graph-based attack-path reasoning system for AWS IAM privilege escalation detection",
    version="2.0.0",
    swagger_ui_parameters={"syntaxHighlight": False},
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS Configuration ─────────────────────────────────────────────────────────

_origins_env = os.getenv("ALLOWED_ORIGINS", "*")
_allowed_origins = [o.strip() for o in _origins_env.split(",")] if _origins_env != "*" else ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=_origins_env != "*",
)

# ── Global Error Handlers ──────────────────────────────────────────────────────

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Handle Pydantic validation errors."""
    logger.warning(f"Validation error on {request.url.path}: {exc}")
    return JSONResponse(
        status_code=400,
        content={
            "detail": "Invalid request format",
            "errors": [
                {"field": str(e.get("loc", "unknown")), "message": e.get("msg", "validation error")}
                for e in exc.errors()
            ]
        }
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handle unexpected exceptions."""
    logger.error(f"Unexpected error on {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )


# ── Health & Diagnostics ──────────────────────────────────────────────────────

@app.get("/", tags=["diagnostics"])
def root():
    """Health check endpoint."""
    return {
        "message": "DarkState Backend Running",
        "version": "2.0.0",
        "status": "operational"
    }


@app.get("/health", tags=["diagnostics"])
def health_check():
    """Detailed health check."""
    neo4j_status = "connected" if neo4j_db.is_connected() else "disconnected"
    return {
        "status": "operational",
        "neo4j": neo4j_status,
        "timestamp": __import__("datetime").datetime.utcnow().isoformat()
    }


@app.get("/test-neo4j", tags=["diagnostics"])
def test_neo4j():
    """Test Neo4j connection."""
    try:
        logger.info("Testing Neo4j connection")
        query = "RETURN 'Neo4j Connected Successfully' AS message"
        result = neo4j_db.run_query(query)
        logger.info("Neo4j connection test passed")
        return {"status": "success", "message": result[0]["message"] if result else "Connected"}
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j connection test failed: {e}")
        return {"status": "failed", "error": str(e)}, 503
    except Exception as e:
        logger.error(f"Unexpected error in Neo4j test: {e}")
        return {"status": "error", "error": str(e)}, 500


# ── Router Registration ────────────────────────────────────────────────────────

app.include_router(auth.router, tags=["authentication"])
app.include_router(auth.router, prefix="/api", tags=["authentication"])
app.include_router(cloud.router, tags=["cloud"])
app.include_router(scenarios.router, tags=["scenarios"])
app.include_router(graph.router, tags=["graph"])
app.include_router(analysis.router, tags=["analysis"])
app.include_router(parsers.router, tags=["parsers"])


# ── List Scenarios (kept in main for backwards compatibility) ────────────────

@app.get("/scenarios", tags=["scenarios"])
def list_scenarios():
    """List all scenarios with metadata."""
    try:
        logger.debug("Listing all scenarios")
        query = """
        MATCH (s:Scenario)
        OPTIONAL MATCH (s)-[:CONTAINS]->(n)
        OPTIONAL MATCH (s)-[:CONTAINS]->(a)-[r]->(b)
        WITH s, COUNT(DISTINCT n) AS nodeCount, COUNT(r) AS relCount
        RETURN s.name AS name, nodeCount AS nodes, relCount AS relationships
        ORDER BY s.name
        """
        res = neo4j_db.run_query(query)
        logger.info(f"Listed {len(res)} scenarios")
        return {"value": res}
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in list_scenarios: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Error listing scenarios: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ── Startup/Shutdown ──────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup_event():
    """Run on application startup."""
    logger.info("=" * 60)
    logger.info("DarkState Backend Starting...")
    logger.info("=" * 60)
    
    # Verify Neo4j connection
    if neo4j_db.is_connected():
        logger.info("Neo4j connection verified")
        try:
            info = neo4j_db.get_server_info()
            if info:
                logger.info(f"Neo4j server: {info}")
        except:
            pass
    else:
        logger.error("Neo4j connection failed - some features may not work")
    
    logger.info("=" * 60)
    logger.info("Backend ready to accept requests")
    logger.info("=" * 60)


@app.on_event("shutdown")
async def shutdown_event():
    """Run on application shutdown."""
    logger.info("Shutting down DarkState Backend...")
    neo4j_db.close()
    logger.info("Goodbye!")

