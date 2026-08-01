"""
API surface assembly.

Everything the frontend calls lives under /api. Health endpoints stay at the
root so container probes and load balancers can reach them without knowing the
API prefix.
"""

from fastapi import APIRouter

from app.api.routes import analysis, auth, cloud, findings, graph, policies, scenarios, search

#: Mounted at the application root.
health_router = APIRouter()

#: Mounted at /api.
api_router = APIRouter(prefix="/api")

for _router in (
    auth.router,
    scenarios.router,
    cloud.router,
    graph.router,
    analysis.router,
    findings.router,
    search.router,
    policies.router,
):
    api_router.include_router(_router)
