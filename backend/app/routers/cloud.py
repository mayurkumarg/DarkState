from fastapi import APIRouter, Depends
from typing import Optional
from app.services.cloud_collector import CloudCollector
from app.config import USE_REAL_AWS, LOCALSTACK_URL
from app.routers.auth import get_current_user
from app.database.mongo_connection import get_mongo_db
from app.cache import invalidate_scenario

router = APIRouter()
collector = CloudCollector()


@router.get("/cloud/users")
def get_users():
    users = collector.list_users()
    return {"users": users}


@router.get("/cloud/roles")
def get_roles():
    roles = collector.list_roles()
    return {"roles": roles}


@router.post("/cloud/collect")
def collect_and_build(
    scenario_name: Optional[str] = None,
    current_user: dict = Depends(get_current_user),
):
    """
    Full IAM collection pipeline from the user's active AWS connection.
    If no scenario_name is provided, auto-generates one from the AWS account ID
    and profile name so the scenario is always tied to the correct account.
    Returns scenario_name in the response so the frontend can auto-select it.
    """
    try:
        db   = get_mongo_db()
        user = db.users.find_one({"_id": current_user["user_id"]})

        if user and user.get("aws_configured"):
            # Resolve active connection for credentials + account metadata
            active_id   = user.get("active_connection_id", "")
            connections = user.get("aws_connections", [])
            active_conn = next((c for c in connections if c["id"] == active_id), None)

            # Use active connection creds (kept in sync on flat fields too)
            tenant_collector = CloudCollector(
                use_real_aws=True,
                aws_access_key_id=user.get("aws_access_key_id"),
                aws_secret_access_key=user.get("aws_secret_access_key"),
                aws_region=user.get("aws_region", "us-east-1"),
                aws_role_arn=user.get("aws_role_arn") or None,
            )

            # Auto-generate scenario name from account ID + profile if not given
            if not scenario_name:
                account_id   = user.get("aws_account_id", "")
                profile_name = (active_conn or {}).get("profile_name", "")
                if account_id:
                    scenario_name = (
                        f"AWS-{account_id}-{profile_name}"
                        if profile_name and profile_name != account_id
                        else f"AWS-{account_id}"
                    )
        else:
            # No AWS credentials configured — fall back to LocalStack
            tenant_collector = CloudCollector(use_real_aws=False)

        result = tenant_collector.collect_and_build(scenario_name)
        invalidate_scenario(scenario_name)
        return {"status": "collected", "scenario_name": scenario_name, **result}
    except Exception as e:
        return {"error": str(e)}


@router.post("/cloud/collect-all")
def collect_all_sources(scenario_name: Optional[str] = None):
    """
    Collect from BOTH LocalStack and real AWS and merge into the same graph.
    LocalStack failures are silently skipped if it is not running.
    """
    merged = {
        "users": 0, "roles": 0,
        "can_assume_edges": 0, "can_escalate_edges": 0,
        "has_access_edges": 0, "escalation_details": [],
        "sources": []
    }

    # Real AWS
    try:
        aws_collector = CloudCollector(use_real_aws=True)
        r = aws_collector.collect_and_build(scenario_name)
        merged["users"]             += r.get("users", 0)
        merged["roles"]             += r.get("roles", 0)
        merged["can_assume_edges"]  += r.get("can_assume_edges", 0)
        merged["can_escalate_edges"]+= r.get("can_escalate_edges", 0)
        merged["has_access_edges"]  += r.get("has_access_edges", 0)
        merged["escalation_details"] += r.get("escalation_details", [])
        merged["sources"].append("aws")
    except Exception as e:
        merged["sources"].append(f"aws_error: {str(e)[:80]}")

    # LocalStack
    try:
        local_collector = CloudCollector(use_real_aws=False)
        # Quick connectivity check before full collect
        local_collector.iam.list_users(MaxItems=1)
        r = local_collector.collect_and_build(scenario_name)
        merged["users"]             += r.get("users", 0)
        merged["roles"]             += r.get("roles", 0)
        merged["can_assume_edges"]  += r.get("can_assume_edges", 0)
        merged["can_escalate_edges"]+= r.get("can_escalate_edges", 0)
        merged["has_access_edges"]  += r.get("has_access_edges", 0)
        merged["escalation_details"] += r.get("escalation_details", [])
        merged["sources"].append("localstack")
    except Exception as e:
        merged["sources"].append(f"localstack_skipped: {str(e)[:80]}")

    return {"status": "collected", **merged}
