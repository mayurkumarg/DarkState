from fastapi import APIRouter
from typing import Optional
from app.services.cloud_collector import CloudCollector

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
def collect_and_build(scenario_name: Optional[str] = None):
    """
    Full IAM collection pipeline from LocalStack/AWS:
      1. List all users  → User nodes in Neo4j
      2. List all roles  → Role nodes in Neo4j
      3. Parse trust policies → CAN_ASSUME edges
      4. Parse role policies  → CAN_ESCALATE edges (via policy_parser)
                              → Resource nodes + HAS_ACCESS edges

    Pass ?scenario_name=MyScenario to scope everything to a named scenario.
    """
    try:
        result = collector.collect_and_build(scenario_name)
        return {"status": "collected", **result}
    except Exception as e:
        return {"error": str(e)}
