from fastapi import APIRouter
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


@router.get("/build-relationships")
def build_relationships():
    collector.create_test_relationships()
    return {"status": "relationships created"}
