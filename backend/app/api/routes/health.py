"""Health and diagnostics endpoints."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.core.cache import cache_status
from app.core.config import settings
from app.db import mongo
from app.db.neo4j import neo4j_client
from app.parsers.escalation_registry import ESCALATION_REGISTRY, REGISTRY_VERSION
from app.services.cloud_collector import CloudCollector

router = APIRouter(tags=["diagnostics"])

API_VERSION = "2.1.0"


@router.get("/", summary="Service banner")
def root() -> dict:
    return {
        "service": "DarkState Security Engine",
        "version": API_VERSION,
        "status": "operational",
        "docs": "/docs",
    }


@router.get("/health", summary="Liveness check")
def health() -> dict:
    """Cheap liveness probe — does not touch any dependency."""
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/health/detailed", summary="Dependency readiness")
def detailed_health() -> dict:
    """
    Readiness probe reporting every dependency.

    Always returns 200 so a degraded dependency is visible in the payload
    rather than collapsing into an opaque failure.
    """
    graph_connected = neo4j_client.is_connected()
    cloud = CloudCollector().check_connection()

    dependencies = {
        "neo4j": {
            "connected": graph_connected,
            "uri": settings.neo4j_uri,
            "version": neo4j_client.server_version() if graph_connected else None,
        },
        "mongodb": {"connected": mongo.is_connected()},
        "cloud_provider": cloud,
        "cache": cache_status(),
    }

    degraded = [
        name
        for name, state in dependencies.items()
        if name != "cache" and not state.get("connected", state.get("reachable", True))
    ]

    return {
        "status": "degraded" if degraded else "operational",
        "degraded": degraded,
        "version": API_VERSION,
        "environment": settings.environment,
        "escalation_registry": {
            "version": REGISTRY_VERSION,
            "methods": len(ESCALATION_REGISTRY),
        },
        "dependencies": dependencies,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
