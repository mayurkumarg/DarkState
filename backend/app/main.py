"""
DarkState backend — application entry point.

A graph-based attack path reasoning engine for AWS IAM. Models an account as a
directed graph of identities and permissions, then answers: who can reach
administrative privilege, how much damage would each compromise cause, and what
is the cheapest set of changes that closes those paths?

Runs against LocalStack by default; the same code path serves real AWS when a
user connects an account.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.api.routes import health
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    RateLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from app.db import mongo
from app.db.neo4j import neo4j_client

logger = logging.getLogger("darkstate.main")

DESCRIPTION = """
Graph-based attack path reasoning for AWS IAM.

**Typical flow**

1. `POST /api/cloud/collect` — read IAM state from LocalStack or AWS into a scenario,
   or `POST /api/scenarios/samples/enterprise_attack/load` to use the bundled demo.
2. `GET /api/analysis/summary` — dashboard rollup for the scenario.
3. `GET /api/analysis/attack-paths/{username}` — how an identity reaches privilege.
4. `GET /api/analysis/blast-radius/{username}` — what its compromise would cost.
5. `GET /api/analysis/minimum-cut` — the cheapest complete fix.

Errors share one shape: `{"error": {"code", "message", "details"}}`.
"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start-up and shut-down work."""
    configure_logging()

    logger.info("Starting DarkState backend (%s)", settings.environment)

    problems = settings.validate_for_runtime()
    if problems:
        if settings.is_production:
            # Refuse to serve production traffic with development secrets.
            raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))
        for problem in problems:
            logger.warning("Configuration warning: %s", problem)

    # Dependencies are probed but never fatal — the API starts and reports the
    # degraded dependency through /health/detailed rather than crash-looping.
    if neo4j_client.is_connected():
        logger.info("Neo4j ready (%s)", neo4j_client.server_version() or "version unknown")
        neo4j_client.ensure_indexes()
    else:
        logger.warning(
            "Neo4j is not reachable at %s — graph endpoints will return 503 until it is.",
            settings.neo4j_uri,
        )

    if not mongo.is_connected():
        logger.warning("MongoDB is not reachable — authentication endpoints will return 503.")

    logger.info(
        "Cloud provider: %s", "AWS" if settings.use_real_aws else f"LocalStack ({settings.localstack_url})"
    )
    logger.info("Backend ready")

    yield

    logger.info("Shutting down")
    neo4j_client.close()
    mongo.close()


app = FastAPI(
    title="DarkState Security Engine",
    description=DESCRIPTION,
    version=health.API_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_tags=[
        {"name": "diagnostics", "description": "Health and readiness."},
        {"name": "authentication", "description": "Accounts and AWS connection profiles."},
        {"name": "scenarios", "description": "Create, inspect, and delete scenario subgraphs."},
        {"name": "cloud", "description": "Collect IAM state from LocalStack or AWS."},
        {"name": "graph", "description": "Graph data for visualisation."},
        {"name": "analysis", "description": "Attack paths, blast radius, remediation."},
        {"name": "policies", "description": "IAM policy parsing and the escalation registry."},
    ],
)

# CORS is restricted to the configured frontend origins. Credentials are only
# allowed when the origin list is explicit — the wildcard plus credentials
# combination is rejected by browsers anyway.
_origins = settings.cors_origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials="*" not in _origins,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Middleware runs in reverse registration order, so the request context is
# established first and every later layer can log against its request id.
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestContextMiddleware)

register_exception_handlers(app)

app.include_router(health.router)
app.include_router(api_router)
