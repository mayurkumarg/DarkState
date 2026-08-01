"""
Shared route dependencies.

Loading the analysis graph is a dependency rather than something each route
does for itself, so scenario validation, the 404 for an unknown scenario, and
the single graph load per request all happen in exactly one place.
"""

from typing import Annotated, Optional

from fastapi import Depends, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.errors import AuthError
from app.core.security import decode_access_token
from app.core.validation import validate_scenario_name
from app.graph.model import AttackGraph
from app.graph.repository import load_graph

_bearer = HTTPBearer(auto_error=False, description="JWT issued by /auth/login")


def current_user(
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(_bearer)],
) -> dict:
    """Resolve the authenticated user from the Authorization header."""
    if credentials is None:
        raise AuthError("Not authenticated")
    return decode_access_token(credentials.credentials)


CurrentUser = Annotated[dict, Depends(current_user)]


def scenario_param(
    scenario_name: Annotated[
        Optional[str],
        Query(description="Restrict the analysis to one scenario. Omit for the whole graph."),
    ] = None,
) -> Optional[str]:
    """Validate the optional scenario query parameter."""
    return validate_scenario_name(scenario_name) if scenario_name else None


ScenarioName = Annotated[Optional[str], Depends(scenario_param)]


def analysis_graph(scenario: ScenarioName) -> AttackGraph:
    """Load the scenario subgraph once for the request."""
    return load_graph(scenario)


Graph = Annotated[AttackGraph, Depends(analysis_graph)]
