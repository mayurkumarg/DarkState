"""Signup, login, and AWS connection management."""

from typing import Annotated

from fastapi import APIRouter, Query, status

from app.api.deps import CurrentUser
from app.schemas.auth import AWSCredentialsRequest, LoginRequest, SignupRequest
from app.services import audit_service, aws_identity, user_service

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.get("/audit", summary="Security audit trail")
def audit_trail(
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    security_only: Annotated[bool, Query(description="Only failures and destructive actions")] = False,
) -> dict:
    """
    Who did what, and when.

    Scoped to the caller's tenant. Entries expire automatically after the
    configured retention period so the collection is self-limiting.
    """
    events = audit_service.query(user["tenant_id"], limit=limit, security_only=security_only)
    return {"events": events, "total": len(events)}


@router.post("/signup", status_code=status.HTTP_201_CREATED, summary="Create an account")
def signup(data: SignupRequest) -> dict:
    result = user_service.register(data.email, data.password, data.name)
    audit_service.record(
        audit_service.Event.SIGNUP,
        tenant_id=result["user"]["tenant_id"],
        user_id=result["user"]["user_id"],
        actor=result["user"]["email"],
    )
    return result


@router.post("/login", summary="Exchange credentials for a token")
def login(data: LoginRequest) -> dict:
    return user_service.authenticate(data.email, data.password)


@router.get("/me", summary="Current user profile")
def me(user: CurrentUser) -> dict:
    return user_service.public_profile(user_service.get_user(user["user_id"]))


@router.get("/aws-connections", summary="List saved AWS connections")
def list_connections(user: CurrentUser) -> dict:
    return user_service.list_connections(user["user_id"])


@router.post("/aws-credentials", summary="Verify and save AWS credentials")
def save_aws_credentials(data: AWSCredentialsRequest, user: CurrentUser) -> dict:
    """
    Validate credentials against STS before storing them.

    Storing unverified credentials means the failure surfaces much later, in
    the middle of a scan, with no useful error.
    """
    identity = aws_identity.verify_credentials(
        access_key_id=data.aws_access_key_id,
        secret_access_key=data.aws_secret_access_key,
        region=data.aws_region,
        role_arn=data.aws_role_arn,
    )
    result = user_service.save_connection(user["user_id"], data.model_dump(), identity)

    audit_service.record(
        audit_service.Event.AWS_CREDENTIALS_SAVED,
        tenant_id=user["tenant_id"],
        user_id=user["user_id"],
        # The account and identity are recorded; the key itself never is.
        detail={"account_id": identity["account_id"], "arn": identity["arn"]},
    )
    return result


@router.post("/aws-connections/{connection_id}/activate", summary="Switch active AWS connection")
def activate_connection(connection_id: str, user: CurrentUser) -> dict:
    return user_service.activate_connection(user["user_id"], connection_id)


@router.delete("/aws-connections/{connection_id}", summary="Remove one AWS connection")
def delete_connection(connection_id: str, user: CurrentUser) -> dict:
    return user_service.delete_connection(user["user_id"], connection_id)


@router.delete("/aws-credentials", summary="Remove all AWS connections")
def delete_all(user: CurrentUser) -> dict:
    return user_service.delete_all_connections(user["user_id"])
