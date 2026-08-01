"""
Cloud collection endpoints.

Collection runs against LocalStack by default. If the caller has connected a
real AWS account, their stored (encrypted) credentials are used instead and the
scenario is named after the account, so results from different accounts never
land in the same subgraph.
"""

import logging
import re
from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import CurrentUser
from app.core.cache import invalidate_scenario
from app.core.config import settings
from app.core.validation import validate_scenario_name
from app.services import audit_service, user_service
from app.services.cloud_collector import CloudCollector

logger = logging.getLogger("darkstate.api.cloud")

router = APIRouter(prefix="/cloud", tags=["cloud"])

LOCALSTACK_SCENARIO = "LocalStackLab"


def _collector_for(user_id: str) -> tuple[CloudCollector, dict | None]:
    """Build the collector matching the user's active connection."""
    credentials = user_service.get_active_credentials(user_id)

    if credentials is None:
        return CloudCollector(use_real_aws=False), None

    return (
        CloudCollector(
            use_real_aws=True,
            aws_access_key_id=credentials["aws_access_key_id"],
            aws_secret_access_key=credentials["aws_secret_access_key"],
            aws_region=credentials["aws_region"],
            aws_role_arn=credentials["aws_role_arn"],
        ),
        credentials,
    )


def _default_scenario_name(credentials: dict | None) -> str:
    """
    Derive a scenario name that identifies where the data came from.

    Without this, two AWS accounts collected in a row silently overwrite each
    other's graph.
    """
    if credentials is None:
        return LOCALSTACK_SCENARIO

    account_id = credentials.get("aws_account_id", "")
    profile = credentials.get("profile_name", "")

    if not account_id:
        return "AWS-account"

    if profile and profile != account_id:
        # Scenario names are identifiers; strip anything the validator rejects.
        safe_profile = re.sub(r"[^A-Za-z0-9_.\-]", "-", profile).strip("-")
        if safe_profile:
            return f"AWS-{account_id}-{safe_profile}"

    return f"AWS-{account_id}"


@router.get("/status", summary="Cloud provider connectivity")
def cloud_status(user: CurrentUser) -> dict:
    """Report whether the configured IAM endpoint is reachable."""
    collector, credentials = _collector_for(user["user_id"])
    return {
        **collector.check_connection(),
        "default_scenario_name": _default_scenario_name(credentials),
        "using_real_aws": credentials is not None,
        "localstack_url": settings.localstack_url,
    }


@router.get("/identities", summary="List IAM users and roles")
def list_identities(user: CurrentUser) -> dict:
    """Raw identity listing, without building the graph."""
    collector, _ = _collector_for(user["user_id"])
    return {
        "users": collector.list_users(),
        "roles": [name for name, _ in collector.list_roles()],
    }


@router.post("/collect", summary="Collect IAM state into a scenario")
def collect(
    user: CurrentUser,
    scenario_name: Annotated[
        str | None,
        Query(description="Target scenario. Defaults to a name derived from the source account."),
    ] = None,
) -> dict:
    """
    Run the full collection pipeline and build the attack graph.

    Returns the scenario name so the frontend can select it immediately.
    """
    collector, credentials = _collector_for(user["user_id"])

    scenario = (
        validate_scenario_name(scenario_name)
        if scenario_name
        else _default_scenario_name(credentials)
    )

    result = collector.collect_and_build(scenario)
    invalidate_scenario(scenario)

    audit_service.record(
        audit_service.Event.COLLECTION_RUN,
        tenant_id=user["tenant_id"],
        user_id=user["user_id"],
        detail={
            "scenario": scenario,
            "source": result["source"],
            "users": result["users"],
            "roles": result["roles"],
            "account_id": (credentials or {}).get("aws_account_id", ""),
        },
    )

    return {"status": "collected", **result}
